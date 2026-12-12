use crate::file_identity::{FileIdentity, handle_identity};
use crate::inspection::CancellationHandle;
use crate::operation::{
    OperationArtifact, OperationArtifactRole, OperationError, OperationFailureCode,
    OperationMilestone, OperationOutcome, OperationResult, OperationSession,
    SplitArtifactInventoryRecord, SplitPublicationState, SplitReceiptAttribution,
};
use crate::sha256::Sha256Digest;
use crate::split_manifest::{SplitManifestSegment, encode_legacy_manifest, encode_manifest};
use crate::split_operation::{SplitOutputPaths, SplitPlan, SplitReceiptCommitState};
use crate::split_trust::{SplitTrustReceipt, SplitTrustStoreError};
use fs2::FileExt;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::ffi::OsStr;
#[cfg(windows)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::Path;

#[cfg(windows)]
mod windows_relative {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::CreateFileW;

    const FILE_ADD_FILE: u32 = 0x0002;
    const FILE_ADD_SUBDIRECTORY: u32 = 0x0004;
    const FILE_LIST_DIRECTORY: u32 = 0x0001;
    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const FILE_TRAVERSE: u32 = 0x0020;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_SHARE_READ: u32 = 0x0001;
    const FILE_SHARE_WRITE: u32 = 0x0002;
    const FILE_SHARE_DELETE: u32 = 0x0004;
    const FILE_OPEN: u32 = 1;
    const FILE_CREATE: u32 = 2;
    const FILE_DIRECTORY_FILE: u32 = 0x0001;
    const FILE_NON_DIRECTORY_FILE: u32 = 0x0040;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0020;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0080;
    const OBJ_CASE_INSENSITIVE: u32 = 0x0040;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_CREATED: usize = 2;

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[repr(C)]
    struct ObjectAttributes {
        length: u32,
        root_directory: HANDLE,
        object_name: *mut UnicodeString,
        attributes: u32,
        security_descriptor: *mut c_void,
        security_quality_of_service: *mut c_void,
    }

    #[repr(C)]
    struct IoStatusBlock {
        status_or_pointer: isize,
        information: usize,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtCreateFile(
            file_handle: *mut HANDLE,
            desired_access: u32,
            object_attributes: *mut ObjectAttributes,
            io_status_block: *mut IoStatusBlock,
            allocation_size: *const i64,
            file_attributes: u32,
            share_access: u32,
            create_disposition: u32,
            create_options: u32,
            ea_buffer: *mut c_void,
            ea_length: u32,
        ) -> i32;
        fn RtlNtStatusToDosError(status: i32) -> u32;
    }

    pub(super) fn open_parent_for_create(parent: &File, path: &Path) -> io::Result<File> {
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        // SAFETY: the path is NUL terminated and all optional pointers are null.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_ADD_FILE
                    | FILE_ADD_SUBDIRECTORY
                    | FILE_TRAVERSE
                    | FILE_READ_ATTRIBUTES
                    | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW returned a new owned handle.
        let reopened = unsafe { File::from_raw_handle(handle as _) };
        if !reopened.metadata()?.is_dir()
            || handle_identity(parent) != handle_identity(&reopened)
            || crate::file_identity::path_identity(path) != handle_identity(&reopened)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "parent directory identity changed",
            ));
        }
        Ok(reopened)
    }

    pub(super) fn open_directory_for_sync(directory: &File, path: &Path) -> io::Result<File> {
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        // SAFETY: path is NUL terminated and all optional pointers are null.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW returned a new owned handle.
        let reopened = unsafe { File::from_raw_handle(handle as _) };
        if !reopened.metadata()?.is_dir()
            || handle_identity(directory) != handle_identity(&reopened)
            || crate::file_identity::path_identity(path) != handle_identity(&reopened)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory identity changed before synchronization",
            ));
        }
        Ok(reopened)
    }

    pub(super) fn open_child(
        parent: &File,
        name: &OsStr,
        directory: bool,
        create: bool,
        writable: bool,
    ) -> io::Result<File> {
        let mut wide = name.encode_wide().collect::<Vec<_>>();
        if wide.is_empty() || wide.contains(&0) || wide.len() > (u16::MAX as usize / 2) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid child name",
            ));
        }
        let byte_len = (wide.len() * 2) as u16;
        let mut object_name = UnicodeString {
            length: byte_len,
            maximum_length: byte_len,
            buffer: wide.as_mut_ptr(),
        };
        let mut attributes = ObjectAttributes {
            length: std::mem::size_of::<ObjectAttributes>() as u32,
            root_directory: parent.as_raw_handle() as HANDLE,
            object_name: &mut object_name,
            attributes: OBJ_CASE_INSENSITIVE,
            security_descriptor: std::ptr::null_mut(),
            security_quality_of_service: std::ptr::null_mut(),
        };
        let desired_access = if directory {
            FILE_LIST_DIRECTORY
                | FILE_TRAVERSE
                | FILE_READ_ATTRIBUTES
                | SYNCHRONIZE
                | if create {
                    FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_WRITE_ATTRIBUTES
                } else {
                    0
                }
        } else {
            FILE_READ_DATA
                | FILE_READ_ATTRIBUTES
                | SYNCHRONIZE
                | if writable {
                    GENERIC_WRITE | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES
                } else {
                    0
                }
        };
        let mut handle: HANDLE = std::ptr::null_mut();
        let mut io_status = IoStatusBlock {
            status_or_pointer: 0,
            information: 0,
        };
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                desired_access,
                &mut attributes,
                &mut io_status,
                std::ptr::null(),
                if directory {
                    FILE_ATTRIBUTE_DIRECTORY
                } else {
                    FILE_ATTRIBUTE_NORMAL
                },
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                if create { FILE_CREATE } else { FILE_OPEN },
                (if directory {
                    FILE_DIRECTORY_FILE
                } else {
                    FILE_NON_DIRECTORY_FILE
                }) | FILE_SYNCHRONOUS_IO_NONALERT
                    | FILE_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
                0,
            )
        };
        if status < 0 {
            let dos_error = unsafe { RtlNtStatusToDosError(status) };
            return Err(io::Error::from_raw_os_error(dos_error as i32));
        }
        if handle.is_null() || (create && io_status.information != FILE_CREATED) {
            if !handle.is_null() {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(handle);
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exclusive child creation did not create a new entry",
            ));
        }
        // SAFETY: NtCreateFile returned a successful new owned handle.
        Ok(unsafe { File::from_raw_handle(handle as _) })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(any(target_os = "linux", test))]
enum LinuxFat32Evidence {
    Supported,
    AmbiguousClusterCount,
    Unsupported,
}

#[cfg(any(target_os = "linux", test))]
const MSDOS_SUPER_MAGIC: i64 = 0x4d44;
#[cfg(any(target_os = "linux", test))]
const FAT16_MAX_CLUSTERS: u64 = 65_524;
#[cfg(any(target_os = "linux", test))]
const MIN_FAT_CLUSTER_SIZE: u64 = 512;
#[cfg(any(target_os = "linux", test))]
const MAX_FAT_CLUSTER_SIZE: u64 = 65_536;
const MAX_DIRECT_INVENTORY_ENTRIES: usize = 1_024;
const MAX_DIRECT_JOURNAL_NAME_ATTEMPTS: u64 = 1_024;

struct DirectFailure {
    code: OperationFailureCode,
    receipt_state: SplitReceiptCommitState,
    publication_state: SplitPublicationState,
    receipt_attribution: SplitReceiptAttribution,
    archive_attribute_status: Option<crate::split_finalization::SplitArchiveAttributeStatus>,
    journal_created: bool,
}

struct DirectSuccess {
    outcome: OperationOutcome,
    receipt_state: SplitReceiptCommitState,
    publication_state: SplitPublicationState,
    receipt_attribution: SplitReceiptAttribution,
    archive_attribute_status: Option<crate::split_finalization::SplitArchiveAttributeStatus>,
    journal_created: bool,
}

struct DirectJournalCreationFailure {
    code: OperationFailureCode,
    retained: bool,
}

struct DirectDestinationLock {
    file: File,
    name: std::ffi::OsString,
    parent_identity: FileIdentity,
    file_identity: FileIdentity,
    directory: File,
    directory_identity: FileIdentity,
    receipt_directory: File,
    receipt_directory_identity: FileIdentity,
}

#[derive(Clone, Copy)]
enum DestinationLockNamespacePolicy {
    CreateMissing,
    ExistingOnly,
}

impl Drop for DirectDestinationLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

struct DirectReceiptLock {
    file: File,
    file_identity: FileIdentity,
    directory: File,
    directory_identity: FileIdentity,
    receipt_directory: File,
    receipt_directory_identity: FileIdentity,
}

impl Drop for DirectReceiptLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

fn acquire_direct_destination_lock(
    parent: &File,
    parent_identity: FileIdentity,
    parent_path: &Path,
    destination_name: &OsStr,
    session: &OperationSession,
) -> Result<DirectDestinationLock, OperationFailureCode> {
    acquire_direct_destination_lock_with_policy(
        parent,
        parent_identity,
        parent_path,
        destination_name,
        session,
        DestinationLockNamespacePolicy::CreateMissing,
    )?
    .ok_or(OperationFailureCode::PublicationUncertain)
}

/// Opens one destination lock while applying the caller's namespace policy.
/// The occupied-Skip path uses `ExistingOnly`, which never creates entries.
fn acquire_direct_destination_lock_with_policy(
    parent: &File,
    parent_identity: FileIdentity,
    parent_path: &Path,
    destination_name: &OsStr,
    session: &OperationSession,
    namespace_policy: DestinationLockNamespacePolicy,
) -> Result<Option<DirectDestinationLock>, OperationFailureCode> {
    let name = destination_name.to_os_string();
    let parent_path_identity = crate::file_identity::path_identity(parent_path);
    if handle_identity(parent) != Some(parent_identity)
        || parent_path_identity != Some(parent_identity)
        || name == OsStr::new(super::SPLIT_LOCK_DIRECTORY_NAME)
        || name == OsStr::new(super::SPLIT_RECEIPT_LOCK_DIRECTORY_NAME)
    {
        return Err(OperationFailureCode::StalePlan);
    }

    let directory_name = OsStr::new(super::SPLIT_LOCK_DIRECTORY_NAME);
    let Some(directory) =
        open_destination_lock_directory(parent, parent_path, directory_name, namespace_policy)?
    else {
        return Ok(None);
    };
    let directory_identity =
        handle_identity(&directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    if crate::file_identity::path_identity(&parent_path.join(directory_name))
        != Some(directory_identity)
    {
        return Err(OperationFailureCode::PublicationUncertain);
    }

    let receipt_directory_name = OsStr::new(super::SPLIT_RECEIPT_LOCK_DIRECTORY_NAME);
    let Some(receipt_directory) = open_destination_lock_directory(
        &directory,
        &parent_path.join(directory_name),
        receipt_directory_name,
        namespace_policy,
    )?
    else {
        return Ok(None);
    };
    let receipt_directory_identity =
        handle_identity(&receipt_directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    if crate::file_identity::path_identity(
        &parent_path
            .join(directory_name)
            .join(receipt_directory_name),
    ) != Some(receipt_directory_identity)
    {
        return Err(OperationFailureCode::PublicationUncertain);
    }

    match open_directory_at(
        &directory,
        &name,
        &parent_path.join(directory_name).join(&name),
    ) {
        Ok(candidate) if handle_identity(&candidate) == Some(receipt_directory_identity) => {
            return Err(OperationFailureCode::UnsafePath);
        }
        Ok(_) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) => {}
        Err(_) => return Err(OperationFailureCode::UnsafePath),
    }

    let Some(file) = open_destination_lock_file(
        &directory,
        &parent_path.join(directory_name),
        &name,
        namespace_policy,
    )?
    else {
        return Ok(None);
    };
    let metadata = file
        .metadata()
        .map_err(|_| OperationFailureCode::DestinationUnavailable)?;
    let file_identity =
        handle_identity(&file).ok_or(OperationFailureCode::UnsupportedCapability)?;
    if !metadata.file_type().is_file()
        || metadata.len() != 0
        || file_identity == parent_identity
        || file_identity == directory_identity
        || file_identity == receipt_directory_identity
        || !file_identity.same_filesystem_as(directory_identity)
    {
        return Err(OperationFailureCode::UnsafePath);
    }
    match FileExt::try_lock_exclusive(&file) {
        Ok(()) => {}
        Err(error) if direct_destination_lock_is_contended(&error) => {
            return Err(OperationFailureCode::DestinationBusy);
        }
        Err(_) => return Err(OperationFailureCode::DestinationUnavailable),
    }

    let lock = DirectDestinationLock {
        file,
        name,
        parent_identity,
        file_identity,
        directory,
        directory_identity,
        receipt_directory,
        receipt_directory_identity,
    };
    lock.validate(parent, parent_identity, parent_path)?;
    check_cancelled(session)?;
    Ok(Some(lock))
}

/// Opens an existing destination lock for an occupied Skip. If the lock
/// namespace, receipt-lock directory, or destination entry is missing, this
/// helper returns without creating any of them.
fn try_acquire_existing_direct_destination_lock(
    parent: &File,
    parent_identity: FileIdentity,
    parent_path: &Path,
    destination_name: &OsStr,
    session: &OperationSession,
) -> Result<Option<DirectDestinationLock>, OperationFailureCode> {
    acquire_direct_destination_lock_with_policy(
        parent,
        parent_identity,
        parent_path,
        destination_name,
        session,
        DestinationLockNamespacePolicy::ExistingOnly,
    )
}

fn open_destination_lock_directory(
    parent: &File,
    parent_path: &Path,
    name: &OsStr,
    namespace_policy: DestinationLockNamespacePolicy,
) -> Result<Option<File>, OperationFailureCode> {
    match namespace_policy {
        DestinationLockNamespacePolicy::CreateMissing => {
            open_or_create_directory_at(parent, parent_path, name)
                .map(Some)
                .map_err(|_| OperationFailureCode::PublicationUncertain)
        }
        DestinationLockNamespacePolicy::ExistingOnly => {
            let path = parent_path.join(name);
            match open_directory_at(parent, name, &path) {
                Ok(directory) => Ok(Some(directory)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(OperationFailureCode::PublicationUncertain),
            }
        }
    }
}

fn open_destination_lock_file(
    directory: &File,
    directory_path: &Path,
    name: &OsStr,
    namespace_policy: DestinationLockNamespacePolicy,
) -> Result<Option<File>, OperationFailureCode> {
    match namespace_policy {
        DestinationLockNamespacePolicy::CreateMissing => {
            open_or_create_lock_file(directory, directory_path, name)
                .map(Some)
                .map_err(|_| OperationFailureCode::DestinationUnavailable)
        }
        DestinationLockNamespacePolicy::ExistingOnly => {
            match open_writable_file_child(directory, directory_path, name) {
                Ok(file) => Ok(Some(file)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(OperationFailureCode::DestinationUnavailable),
            }
        }
    }
}

/// Recognizes lock contention reported by the platform locking API.
fn direct_destination_lock_is_contended(error: &io::Error) -> bool {
    error.kind() == fs2::lock_contended_error().kind()
}

impl DirectDestinationLock {
    fn validate(
        &self,
        parent: &File,
        parent_identity: FileIdentity,
        parent_path: &Path,
    ) -> Result<(), OperationFailureCode> {
        if handle_identity(parent) != Some(parent_identity)
            || crate::file_identity::path_identity(parent_path) != Some(parent_identity)
            || handle_identity(&self.file) != Some(self.file_identity)
            || handle_identity(&self.directory) != Some(self.directory_identity)
            || handle_identity(&self.receipt_directory) != Some(self.receipt_directory_identity)
        {
            return Err(OperationFailureCode::PublicationUncertain);
        }
        let directory = open_directory_at(
            parent,
            OsStr::new(super::SPLIT_LOCK_DIRECTORY_NAME),
            &parent_path.join(super::SPLIT_LOCK_DIRECTORY_NAME),
        )
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
        if handle_identity(&directory) != Some(self.directory_identity) {
            return Err(OperationFailureCode::PublicationUncertain);
        }
        let receipt_directory = open_directory_at(
            &directory,
            OsStr::new(super::SPLIT_RECEIPT_LOCK_DIRECTORY_NAME),
            &parent_path
                .join(super::SPLIT_LOCK_DIRECTORY_NAME)
                .join(super::SPLIT_RECEIPT_LOCK_DIRECTORY_NAME),
        )
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
        if handle_identity(&receipt_directory) != Some(self.receipt_directory_identity) {
            return Err(OperationFailureCode::PublicationUncertain);
        }
        let file = open_file_child(
            &directory,
            &parent_path.join(super::SPLIT_LOCK_DIRECTORY_NAME),
            &self.name,
        )
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
        if handle_identity(&file) != Some(self.file_identity) {
            return Err(OperationFailureCode::PublicationUncertain);
        }
        Ok(())
    }
}

fn acquire_direct_receipt_lock(
    parent: &File,
    parent_path: &Path,
    destination_lock: &DirectDestinationLock,
    session: &OperationSession,
) -> Result<DirectReceiptLock, OperationFailureCode> {
    destination_lock.validate(parent, destination_lock.parent_identity, parent_path)?;
    let directory_name = OsStr::new(super::SPLIT_LOCK_DIRECTORY_NAME);
    let receipt_directory_name = OsStr::new(super::SPLIT_RECEIPT_LOCK_DIRECTORY_NAME);
    let directory = open_directory_at(parent, directory_name, &parent_path.join(directory_name))
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    if handle_identity(&directory) != Some(destination_lock.directory_identity) {
        return Err(OperationFailureCode::PublicationUncertain);
    }
    let receipt_directory = open_directory_at(
        &directory,
        receipt_directory_name,
        &parent_path
            .join(directory_name)
            .join(receipt_directory_name),
    )
    .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    let receipt_directory_identity =
        handle_identity(&receipt_directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    if receipt_directory_identity != destination_lock.receipt_directory_identity {
        return Err(OperationFailureCode::PublicationUncertain);
    }
    let lock_name = OsStr::new(super::SPLIT_RECEIPT_LOCK_NAME);
    let file = open_or_create_lock_file(
        &receipt_directory,
        &parent_path
            .join(directory_name)
            .join(receipt_directory_name),
        lock_name,
    )
    .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    let metadata = file
        .metadata()
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    let file_identity =
        handle_identity(&file).ok_or(OperationFailureCode::UnsupportedCapability)?;
    if !metadata.file_type().is_file()
        || metadata.len() != 0
        || file_identity == destination_lock.directory_identity
        || file_identity == receipt_directory_identity
    {
        return Err(OperationFailureCode::PublicationUncertain);
    }
    loop {
        check_cancelled(session)?;
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => break,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(OperationFailureCode::PublicationUncertain),
        }
    }
    sync_directory(
        &receipt_directory,
        &parent_path
            .join(directory_name)
            .join(receipt_directory_name),
    )
    .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    let lock = DirectReceiptLock {
        file,
        file_identity,
        directory,
        directory_identity: destination_lock.directory_identity,
        receipt_directory,
        receipt_directory_identity,
    };
    lock.validate(parent, destination_lock, parent_path)?;
    Ok(lock)
}

impl DirectReceiptLock {
    fn validate(
        &self,
        parent: &File,
        destination_lock: &DirectDestinationLock,
        parent_path: &Path,
    ) -> Result<(), OperationFailureCode> {
        destination_lock.validate(parent, destination_lock.parent_identity, parent_path)?;
        if handle_identity(&self.file) != Some(self.file_identity)
            || handle_identity(&self.directory) != Some(self.directory_identity)
            || handle_identity(&self.receipt_directory) != Some(self.receipt_directory_identity)
        {
            return Err(OperationFailureCode::PublicationUncertain);
        }
        let receipt_directory_path = parent_path
            .join(super::SPLIT_LOCK_DIRECTORY_NAME)
            .join(super::SPLIT_RECEIPT_LOCK_DIRECTORY_NAME);
        let receipt_directory = open_directory_at(
            &self.directory,
            OsStr::new(super::SPLIT_RECEIPT_LOCK_DIRECTORY_NAME),
            &receipt_directory_path,
        )
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
        if handle_identity(&receipt_directory) != Some(self.receipt_directory_identity) {
            return Err(OperationFailureCode::PublicationUncertain);
        }
        let file = open_file_child(
            &receipt_directory,
            &receipt_directory_path,
            OsStr::new(super::SPLIT_RECEIPT_LOCK_NAME),
        )
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
        if handle_identity(&file) != Some(self.file_identity) {
            return Err(OperationFailureCode::PublicationUncertain);
        }
        Ok(())
    }
}

fn open_or_create_directory_at(
    parent: &File,
    parent_path: &Path,
    name: &OsStr,
) -> io::Result<File> {
    match open_directory_at(parent, name, &parent_path.join(name)) {
        Ok(directory) => Ok(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match create_directory_exclusive(parent, parent_path, name) {
                Ok(directory) => Ok(directory),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    open_directory_at(parent, name, &parent_path.join(name))
                }
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

fn open_or_create_lock_file(parent: &File, parent_path: &Path, name: &OsStr) -> io::Result<File> {
    match open_lock_file(parent, parent_path, name) {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match create_file_exclusive(parent, parent_path, name) {
                Ok(file) => {
                    drop(file);
                    sync_directory(parent, parent_path)?;
                    open_lock_file(parent, parent_path, name)
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    open_lock_file(parent, parent_path, name)
                }
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

fn open_lock_file(parent: &File, parent_path: &Path, name: &OsStr) -> io::Result<File> {
    verify_parent_path(parent, parent_path)?;
    let path = parent_path.join(name);
    #[cfg(unix)]
    let file = {
        let name_c = c_name(name)?;
        // SAFETY: the parent descriptor is live and the name is one path component.
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new owned file descriptor.
        unsafe { File::from_raw_fd(descriptor) }
    };
    #[cfg(windows)]
    let file = match windows_relative::open_child(parent, name, false, false, true) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let create_parent = windows_relative::open_parent_for_create(parent, parent_path)?;
            match windows_relative::open_child(&create_parent, name, false, true, true) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    windows_relative::open_child(parent, name, false, false, true)?
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    if !file.metadata()?.file_type().is_file()
        || crate::file_identity::path_identity(&path) != handle_identity(&file)
        || handle_identity(parent) != crate::file_identity::path_identity(parent_path)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "lock file identity changed",
        ));
    }
    Ok(file)
}

fn reject_pending_journals(
    parent: &File,
    parent_path: &Path,
    destination_name: &OsStr,
    session: &OperationSession,
    blocked_journal_name: &mut Option<std::ffi::OsString>,
) -> Result<(), OperationFailureCode> {
    let parent_identity =
        handle_identity(parent).ok_or(OperationFailureCode::UnsupportedCapability)?;
    verify_parent_path(parent, parent_path)
        .map_err(|_| OperationFailureCode::PublicationUncertain)?;
    let (transaction_id, _) = direct_transaction_names_for_attempt(destination_name, 0);
    let journal_prefix = format!(".nscb-split-{transaction_id}");
    let entries =
        fs::read_dir(parent_path).map_err(|_| OperationFailureCode::DestinationUnavailable)?;
    for entry in entries {
        check_cancelled(session)?;
        let entry = entry.map_err(|_| OperationFailureCode::PublicationUncertain)?;
        let name = entry.file_name();
        let name_text = name.to_string_lossy();
        if !name_text.starts_with(&journal_prefix) || !name_text.ends_with(".journal") {
            continue;
        }
        let journal = match open_direct_journal_writer(parent, parent_path, &name) {
            Ok(journal) => journal,
            Err(_) => {
                *blocked_journal_name = Some(name);
                return Err(OperationFailureCode::PublicationUncertain);
            }
        };
        if matches!(
            journal.record.phase,
            super::JournalPhase::Completed | super::JournalPhase::CleanupComplete
        ) {
            continue;
        }
        *blocked_journal_name = Some(name);
        return Err(OperationFailureCode::PublicationUncertain);
    }
    if handle_identity(parent) != Some(parent_identity)
        || crate::file_identity::path_identity(parent_path) != Some(parent_identity)
    {
        return Err(OperationFailureCode::PublicationUncertain);
    }
    Ok(())
}

/// Rechecks the destination, mount, lock, and journal before skipping an occupied bundle.
fn validate_direct_skip_state(
    state: &mut super::SplitPlanState<'_>,
    snapshot: &super::SplitPlanSnapshot,
    mount: Fat32MountIdentity,
    destination_lock: Option<&DirectDestinationLock>,
    session: &OperationSession,
) -> Result<(), OperationFailureCode> {
    let parent_path = snapshot
        .bundle_directory
        .parent()
        .ok_or(OperationFailureCode::UnsafePath)?;
    if let Some(destination_lock) = destination_lock {
        destination_lock.validate(
            &state.destination_parent,
            state.destination_parent_identity,
            parent_path,
        )?;
    }
    reject_pending_journals(
        &state.destination_parent,
        parent_path,
        state.destination_name.as_os_str(),
        session,
        &mut state.direct_journal_name,
    )?;
    mount.verify_parent(&state.destination_parent, parent_path)?;
    if crate::file_identity::path_identity(&snapshot.bundle_directory) != state.destination_identity
    {
        return Err(OperationFailureCode::DestinationChanged);
    }
    Ok(())
}

pub(super) fn execute(
    mut plan: SplitPlan<'_>,
    session: &OperationSession,
    cancellation: Option<CancellationHandle>,
) -> OperationResult {
    let output = super::output_paths_from_snapshot(&plan.snapshot, None);
    let mut admission = match session.admit_with_cancellation(
        cancellation.as_ref(),
        Some(plan.snapshot.source.size()),
        crate::operation::PublicationApplicability::Publishing,
    ) {
        Ok(admission) => admission,
        Err(code) => {
            return OperationResult::split_failure(
                code,
                vec![OperationMilestone::Planned],
                output,
                SplitReceiptCommitState::NotAttempted,
                false,
                false,
                Vec::new(),
            )
            .with_direct_split_state(
                SplitPublicationState::NotVisible,
                SplitReceiptAttribution::NotAttempted,
            );
        }
    };

    let mut milestones = vec![OperationMilestone::Planned, OperationMilestone::Executing];
    session.record_milestone(OperationMilestone::Executing);
    let transaction = match session.execution_cancellation_handle() {
        Ok(cancellation) => {
            execute_transaction(&mut plan, session, Some(&cancellation), &mut milestones)
        }
        Err(code) => Err(failure(code, false)),
    };
    let (publication_state, journal_created) = match &transaction {
        Ok(success) => (success.publication_state, success.journal_created),
        Err(failure) => (failure.publication_state, failure.journal_created),
    };
    let (artifacts, retained_storage_unknown) = if journal_created {
        collect_direct_artifacts(&plan, publication_state)
    } else {
        (Vec::new(), false)
    };
    let result = match transaction {
        Ok(success)
            if retained_storage_unknown
                && success.publication_state == SplitPublicationState::SourceBackedQualified =>
        {
            direct_failure_result(
                DirectFailure {
                    code: OperationFailureCode::PublicationUncertain,
                    receipt_state: success.receipt_state,
                    publication_state: SplitPublicationState::ReceiptUncertain,
                    receipt_attribution: SplitReceiptAttribution::Uncertain,
                    archive_attribute_status: success.archive_attribute_status,
                    journal_created: success.journal_created,
                },
                milestones,
                output,
                artifacts,
                true,
            )
        }
        Ok(success) => OperationResult::split_success(
            success.outcome,
            milestones,
            output,
            success.receipt_state,
            false,
            retained_storage_unknown,
            artifacts,
        )
        .with_direct_split_state(success.publication_state, success.receipt_attribution)
        .with_split_archive_attribute_status(success.archive_attribute_status),
        Err(failure) => direct_failure_result(
            failure,
            milestones,
            output,
            artifacts,
            retained_storage_unknown,
        ),
    };
    admission.finish(&result);
    result
}

/// Executes one direct FAT32 Split transaction.
///
/// An existing bundle is already up to date only when an active receipt
/// matches and a second source, manifest, segment, and path check succeeds
/// after receipt lookup. This path does not create a journal or change the
/// destination namespace. A new bundle reserves its final name and records
/// ownership and trust transitions in a private journal. Both paths
/// revalidate the active receipt and complete while serialized with receipt
/// updates. Before comparing the destination identity, this operation checks
/// only journals whose deterministic names are bound to that destination. It
/// repeats the check under the destination lock before reserving a new bundle.
/// Unrelated journals remain untouched.
fn execute_transaction(
    plan: &mut SplitPlan<'_>,
    session: &OperationSession,
    cancellation: Option<&CancellationHandle>,
    milestones: &mut Vec<OperationMilestone>,
) -> Result<DirectSuccess, DirectFailure> {
    let snapshot = &plan.snapshot;
    let state = &mut plan.state;
    let parent_path = snapshot
        .bundle_directory
        .parent()
        .ok_or_else(|| failure(OperationFailureCode::UnsafePath, false))?;
    let mount = state
        .fat32_mount_identity
        .ok_or_else(|| failure(OperationFailureCode::UnsupportedCapability, false))?;

    check_cancelled(session).map_err(|code| failure(code, false))?;
    mount
        .verify_parent(&state.destination_parent, parent_path)
        .map_err(|code| failure(code, false))?;
    verify_source(state, cancellation).map_err(|code| failure(code, false))?;

    let bundle_name = snapshot
        .bundle_directory
        .file_name()
        .ok_or_else(|| failure(OperationFailureCode::UnsafePath, false))?;
    if let Err(code) = reject_pending_journals(
        &state.destination_parent,
        parent_path,
        bundle_name,
        session,
        &mut state.direct_journal_name,
    ) {
        let mut failure = failure(code, state.direct_journal_name.is_some());
        failure.publication_state = SplitPublicationState::NotVisible;
        return Err(failure);
    }

    let destination_now = crate::file_identity::path_identity(&snapshot.bundle_directory);
    if destination_now != state.destination_identity {
        return Err(failure(OperationFailureCode::DestinationChanged, false));
    }
    if state.destination_identity.is_some() {
        let verification_cancellation = session
            .execution_cancellation_handle()
            .map_err(|code| failure(code, false))?;
        let matches_source =
            verify_existing_bundle(snapshot, state, Some(&verification_cancellation))
                .map_err(|code| failure(code, false))?;
        if matches_source {
            let outcome = if snapshot.conflict_policy == super::ConflictPolicy::Skip {
                OperationOutcome::Skipped
            } else {
                classify_existing_destination(snapshot.conflict_policy, true, false)
                    .expect("an exact, qualified destination is already up to date")
            };
            let manifest_bytes = fs::read(&snapshot.manifest_path)
                .map_err(|_| failure(OperationFailureCode::ValidationFailed, false))?;
            let manifest_sha256 = Sha256Digest::digest(&manifest_bytes);
            let is_cancelled = || {
                session.cancellation_requested().unwrap_or(true)
                    || verification_cancellation.is_cancelled()
            };
            let validation = run_receipt_validation(
                state.trust_store,
                &manifest_sha256,
                &is_cancelled,
                &mut |receipt_result, validation_state, _locked_store| {
                    if validation_state != DirectReceiptValidationState::Serialized {
                        return Err(uncertain_receipt_validation_failure(false));
                    }
                    let receipt = match receipt_result {
                        Ok(Some(receipt))
                            if receipt_matches_source(
                                &receipt,
                                snapshot.source.size(),
                                state.source_sha256,
                                manifest_sha256,
                            ) =>
                        {
                            receipt
                        }
                        Ok(_) => {
                            let mut result =
                                failure(OperationFailureCode::SplitTrustUnavailable, false);
                            result.publication_state = SplitPublicationState::CompleteUnreceipted;
                            return Err(result);
                        }
                        Err(_) => return Err(uncertain_receipt_validation_failure(false)),
                    };
                    match verify_existing_bundle_with_receipt(
                        snapshot,
                        state,
                        Some(&verification_cancellation),
                        Some(&receipt),
                    ) {
                        Ok(true) => {}
                        Ok(false) | Err(OperationFailureCode::ValidationFailed) => {
                            let mut result = failure(OperationFailureCode::ValidationFailed, false);
                            result.publication_state = SplitPublicationState::CompleteUnreceipted;
                            return Err(result);
                        }
                        Err(code) => {
                            let mut result = failure(code, false);
                            result.publication_state = SplitPublicationState::CompleteUnreceipted;
                            return Err(result);
                        }
                    }
                    #[cfg(test)]
                    if direct_test_interruption_requested(
                        state,
                        super::SplitTestFailpoint::DirectCancelBeforeExistingBundleCompletion,
                    ) {
                        let _ = session.cancel();
                    }
                    if !session.begin_completion().unwrap_or(false) {
                        let mut result = failure(OperationFailureCode::Cancelled, false);
                        result.receipt_state = SplitReceiptCommitState::ConfirmedCommitted;
                        result.publication_state = SplitPublicationState::SourceBackedQualified;
                        result.receipt_attribution = SplitReceiptAttribution::ExistingActiveReceipt;
                        return Err(result);
                    }
                    Ok(DirectSuccess {
                        outcome,
                        receipt_state: SplitReceiptCommitState::ConfirmedCommitted,
                        publication_state: SplitPublicationState::SourceBackedQualified,
                        receipt_attribution: SplitReceiptAttribution::ExistingActiveReceipt,
                        archive_attribute_status: None,
                        journal_created: false,
                    })
                },
            );
            match validation {
                ReceiptValidationRun::Invoked {
                    action_result: Ok(success),
                    writer_result: Ok(()),
                } => {
                    milestones.push(OperationMilestone::Validated);
                    session.record_milestone(OperationMilestone::Validated);
                    return Ok(success);
                }
                ReceiptValidationRun::Invoked {
                    action_result: Err(result),
                    writer_result: Ok(()),
                } => return Err(result),
                ReceiptValidationRun::NotInvoked if is_cancelled() => {
                    let mut result = failure(OperationFailureCode::Cancelled, false);
                    result.publication_state = SplitPublicationState::CompleteUnreceipted;
                    return Err(result);
                }
                ReceiptValidationRun::NotInvoked
                | ReceiptValidationRun::Repeated
                | ReceiptValidationRun::Invoked {
                    writer_result: Err(_),
                    ..
                } => return Err(uncertain_receipt_validation_failure(false)),
            }
        }
    }

    if state.destination_identity.is_some()
        && state.skipped
        && snapshot.conflict_policy == super::ConflictPolicy::Skip
    {
        // An occupied bundle stays unchanged on Skip. Acquire a cooperating
        // writer's lock only when the complete lock entry already exists.
        let mut destination_lock = try_acquire_existing_direct_destination_lock(
            &state.destination_parent,
            state.destination_parent_identity,
            parent_path,
            bundle_name,
            session,
        )
        .map_err(|code| failure(code, false))?;
        let mut selected_manifest =
            super::qualified_split_manifest(snapshot, state.trust_store, cancellation)
                .ok_or_else(|| failure(OperationFailureCode::DestinationConflict, false))?;
        check_cancelled(session).map_err(|code| failure(code, false))?;
        validate_direct_skip_state(state, snapshot, mount, destination_lock.as_ref(), session)
            .map_err(|code| failure(code, state.direct_journal_name.is_some()))?;
        // Writers reject an occupied destination, and FAT32 replacement is unsupported.
        // A lock namespace that appears after the rescan cannot turn this Skip into a write.
        if destination_lock.is_none() {
            destination_lock = try_acquire_existing_direct_destination_lock(
                &state.destination_parent,
                state.destination_parent_identity,
                parent_path,
                bundle_name,
                session,
            )
            .map_err(|code| failure(code, false))?;
        }
        if destination_lock.is_some() {
            validate_direct_skip_state(state, snapshot, mount, destination_lock.as_ref(), session)
                .map_err(|code| failure(code, state.direct_journal_name.is_some()))?;
            selected_manifest =
                super::qualified_split_manifest(snapshot, state.trust_store, cancellation)
                    .ok_or_else(|| failure(OperationFailureCode::DestinationConflict, false))?;
            check_cancelled(session).map_err(|code| failure(code, false))?;
            validate_direct_skip_state(state, snapshot, mount, destination_lock.as_ref(), session)
                .map_err(|code| failure(code, state.direct_journal_name.is_some()))?;
        }

        let manifest_sha256 = selected_manifest.sha256;
        let trust_store = state.trust_store;
        let is_cancelled = || {
            session.cancellation_requested().unwrap_or(true)
                || cancellation.is_some_and(CancellationHandle::is_cancelled)
        };
        let validation = run_receipt_validation(
            trust_store,
            &manifest_sha256,
            &is_cancelled,
            &mut |receipt_result, validation_state, locked_store| {
                if validation_state != DirectReceiptValidationState::Serialized {
                    return Err(uncertain_receipt_validation_failure(false));
                }
                let Some(locked_store) = locked_store else {
                    return Err(uncertain_receipt_validation_failure(false));
                };
                if super::split_manifest_sha256_at(
                    &snapshot.bundle_directory,
                    &selected_manifest.canonical_directory,
                ) != Some(manifest_sha256)
                {
                    return Err(failure(OperationFailureCode::DestinationChanged, false));
                }
                match receipt_result {
                    Ok(Some(receipt))
                        if receipt.manifest_sha256() == &manifest_sha256
                            && !receipt.is_revoked() => {}
                    Ok(_) => {
                        return Err(failure(OperationFailureCode::DestinationConflict, false));
                    }
                    Err(_) => return Err(uncertain_receipt_validation_failure(false)),
                }
                if super::qualified_split_manifest_with_store(snapshot, locked_store, cancellation)
                    != Some(selected_manifest.clone())
                {
                    return Err(failure(OperationFailureCode::DestinationConflict, false));
                }
                validate_direct_skip_state(
                    state,
                    snapshot,
                    mount,
                    destination_lock.as_ref(),
                    session,
                )
                .map_err(|code| failure(code, state.direct_journal_name.is_some()))?;
                if super::split_manifest_sha256_at(
                    &snapshot.bundle_directory,
                    &selected_manifest.canonical_directory,
                ) != Some(manifest_sha256)
                {
                    return Err(failure(OperationFailureCode::DestinationChanged, false));
                }
                check_cancelled(session).map_err(|code| failure(code, false))?;
                #[cfg(test)]
                if direct_test_interruption_requested(
                    state,
                    super::SplitTestFailpoint::DirectCancelBeforeExistingBundleCompletion,
                ) {
                    let _ = session.cancel();
                }
                if !session.begin_completion().unwrap_or(false) {
                    return Err(failure(OperationFailureCode::Cancelled, false));
                }
                Ok(DirectSuccess {
                    outcome: OperationOutcome::Skipped,
                    receipt_state: SplitReceiptCommitState::NotAttempted,
                    publication_state: SplitPublicationState::NotVisible,
                    receipt_attribution: SplitReceiptAttribution::NotAttempted,
                    archive_attribute_status: None,
                    journal_created: false,
                })
            },
        );
        return match validation {
            ReceiptValidationRun::Invoked {
                action_result: Ok(success),
                writer_result: Ok(()),
            } => Ok(success),
            ReceiptValidationRun::Invoked {
                action_result: Err(failure),
                writer_result: Ok(()),
            } => Err(failure),
            ReceiptValidationRun::NotInvoked if is_cancelled() => {
                Err(failure(OperationFailureCode::Cancelled, false))
            }
            ReceiptValidationRun::NotInvoked
            | ReceiptValidationRun::Repeated
            | ReceiptValidationRun::Invoked {
                writer_result: Err(_),
                ..
            } => Err(uncertain_receipt_validation_failure(false)),
        };
    }

    check_cancelled(session).map_err(|code| failure(code, false))?;
    mount
        .verify_parent(&state.destination_parent, parent_path)
        .map_err(|code| failure(code, false))?;
    let destination_lock = acquire_direct_destination_lock(
        &state.destination_parent,
        state.destination_parent_identity,
        parent_path,
        bundle_name,
        session,
    )
    .map_err(|code| failure(code, false))?;
    destination_lock
        .validate(
            &state.destination_parent,
            state.destination_parent_identity,
            parent_path,
        )
        .map_err(|code| failure(code, false))?;
    if let Err(code) = reject_pending_journals(
        &state.destination_parent,
        parent_path,
        bundle_name,
        session,
        &mut state.direct_journal_name,
    ) {
        let mut failure = failure(code, state.direct_journal_name.is_some());
        failure.publication_state = SplitPublicationState::NotVisible;
        return Err(failure);
    }
    if crate::file_identity::path_identity(&snapshot.bundle_directory) != state.destination_identity
    {
        return Err(failure(OperationFailureCode::DestinationChanged, false));
    }
    if state.destination_identity.is_some() {
        let contains_qualified_set = state.skipped
            && super::bundle_contains_one_qualified_split_set(
                snapshot,
                state.trust_store,
                cancellation,
            );
        check_cancelled(session).map_err(|code| failure(code, false))?;
        let outcome =
            classify_existing_destination(snapshot.conflict_policy, false, contains_qualified_set)
                .map_err(|code| failure(code, false))?;
        destination_lock
            .validate(
                &state.destination_parent,
                state.destination_parent_identity,
                parent_path,
            )
            .map_err(|code| failure(code, false))?;
        mount
            .verify_parent(&state.destination_parent, parent_path)
            .map_err(|code| failure(code, false))?;
        if crate::file_identity::path_identity(&snapshot.bundle_directory)
            != state.destination_identity
        {
            return Err(failure(OperationFailureCode::DestinationChanged, false));
        }
        return if outcome == OperationOutcome::Skipped {
            Ok(DirectSuccess {
                outcome,
                receipt_state: SplitReceiptCommitState::NotAttempted,
                publication_state: SplitPublicationState::NotVisible,
                receipt_attribution: SplitReceiptAttribution::NotAttempted,
                archive_attribute_status: None,
                journal_created: false,
            })
        } else {
            unreachable!("only Skip can accept a non-matching occupied destination")
        };
    }
    let mut journal = None;
    for attempt in 0..MAX_DIRECT_JOURNAL_NAME_ATTEMPTS {
        let (transaction_id, journal_name) =
            direct_transaction_names_for_attempt(bundle_name, attempt);
        let mut journal_record =
            super::JournalRecord::new_direct_fat32(transaction_id, snapshot, state);
        journal_record.artifacts.push(planned_journal_artifact(
            vec![super::encode_os_name(bundle_name)],
            state.destination_parent_identity,
            super::ArtifactKind::Directory,
        ));
        state.direct_journal_name = Some(journal_name.clone());
        match create_direct_journal(
            &state.destination_parent,
            parent_path,
            &journal_name,
            journal_record,
            #[cfg(test)]
            state.test_failpoint,
        ) {
            Ok(created) => {
                journal = Some(created);
                break;
            }
            Err(error)
                if error.code == OperationFailureCode::DestinationConflict && !error.retained =>
            {
                // Exclusive creation leaves the existing journal untouched; try the next name.
            }
            Err(error) => return Err(failure(error.code, error.retained)),
        }
    }
    let mut journal =
        journal.ok_or_else(|| failure(OperationFailureCode::DestinationConflict, false))?;
    let publication_state = Cell::new(SplitPublicationState::NotVisible);
    let receipt_attribution = Cell::new(SplitReceiptAttribution::NotAttempted);
    let archive_attribute_status =
        Cell::new(None::<crate::split_finalization::SplitArchiveAttributeStatus>);
    let mut retain_failure = |code| {
        let mut failure = failure(code, true);
        failure.publication_state = publication_state.get();
        failure.receipt_attribution = receipt_attribution.get();
        failure.archive_attribute_status = archive_attribute_status.get();
        failure
    };
    #[cfg(test)]
    direct_test_process_loss_checkpoint(state.test_failpoint, "journal-prepared-bound");
    #[cfg(test)]
    if direct_test_interruption_requested(
        state,
        super::SplitTestFailpoint::DirectInterruptionAfterJournalCreate,
    ) {
        return Err(retain_failure(OperationFailureCode::PublicationFailed));
    }
    let bundle = create_directory_exclusive(&state.destination_parent, parent_path, bundle_name)
        .map_err(|error| {
            retain_failure(if error.kind() == io::ErrorKind::AlreadyExists {
                OperationFailureCode::DestinationConflict
            } else {
                OperationFailureCode::PublicationFailed
            })
        })?;
    publication_state.set(SplitPublicationState::VisibleIncomplete);
    milestones.push(OperationMilestone::ProvisionalOutputVisible);
    session.record_milestone(OperationMilestone::ProvisionalOutputVisible);
    let bundle_identity = handle_identity(&bundle)
        .ok_or_else(|| retain_failure(OperationFailureCode::UnsupportedCapability))?;
    journal
        .append(super::JournalPhase::ProvisionalOutputVisible, |record| {
            let root_path = vec![record.staging_name_hex.clone()];
            let root = record
                .artifacts
                .iter_mut()
                .find(|artifact| artifact.relative_path_hex == root_path)
                .expect("the reserved bundle was planned before creation");
            root.state = super::ArtifactState::Created(directory_artifact_evidence(
                bundle_identity,
                &bundle,
            ));
            record.staging_identity = Some(super::identity_string(bundle_identity));
        })
        .map_err(&mut retain_failure)?;
    #[cfg(test)]
    direct_test_process_loss_checkpoint(state.test_failpoint, "provisional-output-journal-synced");

    let bundle_path = snapshot.bundle_directory.as_path();
    sync_directory(&bundle, bundle_path)
        .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
    sync_directory(&state.destination_parent, parent_path)
        .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
    #[cfg(test)]
    direct_test_process_loss_checkpoint(state.test_failpoint, "outer-directory-synced");
    mount
        .verify_child(&bundle, bundle_path)
        .map_err(&mut retain_failure)?;
    check_cancelled(session).map_err(&mut retain_failure)?;
    #[cfg(test)]
    if direct_test_interruption_requested(
        state,
        super::SplitTestFailpoint::DirectInterruptionAfterOuterDirectorySync,
    ) {
        return Err(retain_failure(OperationFailureCode::PublicationFailed));
    }

    let canonical_name = snapshot
        .canonical_directory
        .file_name()
        .ok_or_else(|| retain_failure(OperationFailureCode::UnsafePath))?;
    let canonical_relative = vec![
        super::encode_os_name(bundle_name),
        super::encode_os_name(canonical_name),
    ];
    append_planned_journal_artifacts(
        &mut journal,
        vec![planned_journal_artifact(
            canonical_relative.clone(),
            bundle_identity,
            super::ArtifactKind::Directory,
        )],
    )
    .map_err(&mut retain_failure)?;
    let canonical = create_directory_exclusive(&bundle, bundle_path, canonical_name)
        .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
    let canonical_identity = handle_identity(&canonical)
        .ok_or_else(|| retain_failure(OperationFailureCode::UnsupportedCapability))?;
    record_created_journal_artifact(
        &mut journal,
        &canonical_relative,
        directory_artifact_evidence(canonical_identity, &canonical),
    )
    .map_err(&mut retain_failure)?;
    let canonical_path = snapshot.canonical_directory.as_path();
    mount
        .verify_child(&canonical, canonical_path)
        .map_err(&mut retain_failure)?;

    let mut planned_files = Vec::with_capacity(snapshot.segment_lengths.len() + 1);
    for index in 0..snapshot.segment_lengths.len() {
        let name = planned_segment_name(snapshot, index).map_err(&mut retain_failure)?;
        let mut relative_path = canonical_relative.clone();
        relative_path.push(super::encode_os_name(OsStr::new(&name)));
        planned_files.push(planned_journal_artifact(
            relative_path,
            canonical_identity,
            super::ArtifactKind::RegularFile,
        ));
    }
    let manifest_name = snapshot
        .manifest_path
        .file_name()
        .ok_or_else(|| retain_failure(OperationFailureCode::UnsafePath))?;
    let manifest_relative = vec![
        super::encode_os_name(bundle_name),
        super::encode_os_name(manifest_name),
    ];
    planned_files.push(planned_journal_artifact(
        manifest_relative.clone(),
        bundle_identity,
        super::ArtifactKind::RegularFile,
    ));
    append_planned_journal_artifacts(&mut journal, planned_files).map_err(&mut retain_failure)?;
    journal
        .append(super::JournalPhase::Staging, |_| {})
        .map_err(&mut retain_failure)?;
    #[cfg(test)]
    direct_test_process_loss_checkpoint(state.test_failpoint, "staging-journal-synced");

    let mut source_hasher = Sha256::new();
    let mut total_written = 0_u64;
    let mut segments = Vec::with_capacity(snapshot.segment_lengths.len());
    let mut segment_writers = Vec::with_capacity(snapshot.segment_lengths.len());
    state
        .source_file
        .seek(SeekFrom::Start(0))
        .map_err(|_| retain_failure(OperationFailureCode::SourceChanged))?;
    for (index, &length) in snapshot.segment_lengths.iter().enumerate() {
        check_cancelled(session).map_err(&mut retain_failure)?;
        mount
            .verify_child(&canonical, canonical_path)
            .map_err(&mut retain_failure)?;
        let name = planned_segment_name(snapshot, index).map_err(&mut retain_failure)?;
        let mut part = create_file_exclusive(&canonical, canonical_path, OsStr::new(&name))
            .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
        let mut relative_path = canonical_relative.clone();
        relative_path.push(super::encode_os_name(OsStr::new(&name)));
        let part_identity = handle_identity(&part)
            .ok_or_else(|| retain_failure(OperationFailureCode::UnsupportedCapability))?;
        record_created_journal_artifact(
            &mut journal,
            &relative_path,
            regular_file_artifact_evidence(part_identity, &part, 0, Sha256Digest::digest(&[])),
        )
        .map_err(&mut retain_failure)?;
        let mut part_hasher = Sha256::new();
        let mut remaining = length;
        let mut buffer = [0_u8; super::SPLIT_IO_BUFFER_SIZE];
        while remaining > 0 {
            check_cancelled(session).map_err(&mut retain_failure)?;
            mount
                .verify_child(&canonical, canonical_path)
                .map_err(&mut retain_failure)?;
            let requested = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| retain_failure(OperationFailureCode::SplitSourceSizeUnsupported))?;
            let count = state
                .source_file
                .read(&mut buffer[..requested])
                .map_err(|_| retain_failure(OperationFailureCode::SourceChanged))?;
            if count == 0 {
                return Err(retain_failure(OperationFailureCode::SourceChanged));
            }
            write_direct_segment_chunk(
                &mut part,
                &buffer[..count],
                #[cfg(test)]
                state.test_failpoint,
            )
            .map_err(|error| retain_failure(direct_write_failure(&error)))?;
            part_hasher.update(&buffer[..count]);
            source_hasher.update(&buffer[..count]);
            remaining -= count as u64;
            total_written = total_written
                .checked_add(count as u64)
                .ok_or_else(|| retain_failure(OperationFailureCode::SplitSourceSizeUnsupported))?;
            session.record_progress(total_written);
            #[cfg(test)]
            direct_test_request_cancellation(
                state,
                session,
                super::SplitTestFailpoint::DirectCancelDuringStreaming,
            );
        }
        #[cfg(test)]
        if index == 0
            && state.test_failpoint
                == Some(super::SplitTestFailpoint::DirectCorruptSegmentBeforeReadback)
            && length > 0
        {
            let mut corruptible =
                open_writable_file_child(&canonical, canonical_path, OsStr::new(&name))
                    .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
            corruptible
                .seek(SeekFrom::Start(0))
                .and_then(|_| {
                    let mut byte = [0_u8; 1];
                    corruptible.read_exact(&mut byte)?;
                    corruptible.seek(SeekFrom::Start(0))?;
                    byte[0] ^= 0xff;
                    corruptible.write_all(&byte)
                })
                .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
        }
        mount
            .verify_child(&canonical, canonical_path)
            .map_err(&mut retain_failure)?;
        sync_direct_file(
            &part,
            #[cfg(test)]
            state.test_failpoint,
            #[cfg(test)]
            super::SplitTestFailpoint::DirectFailSegmentFileSync,
        )
        .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
        #[cfg(test)]
        direct_test_process_loss_checkpoint(state.test_failpoint, "segment-file-synced");
        segments.push(SplitManifestSegment {
            index: index as u8,
            name,
            size: length,
            sha256: Sha256Digest::from_bytes(part_hasher.finalize().into()),
        });
        segment_writers.push(part);
    }
    let mut extra = [0_u8; 1];
    if state
        .source_file
        .read(&mut extra)
        .map_err(|_| retain_failure(OperationFailureCode::SourceChanged))?
        != 0
        || total_written != snapshot.source.size()
        || Sha256Digest::from_bytes(source_hasher.finalize().into()) != state.source_sha256
    {
        return Err(retain_failure(OperationFailureCode::SourceChanged));
    }
    verify_source(state, cancellation).map_err(&mut retain_failure)?;

    let manifest_bytes = encode_manifest_for_plan(snapshot, state.source_sha256, &segments)
        .map_err(&mut retain_failure)?;
    let manifest_sha256 = Sha256Digest::digest(&manifest_bytes);
    verify_output_contents(
        snapshot,
        state.source_sha256,
        &bundle,
        bundle_path,
        &canonical,
        canonical_path,
        &manifest_bytes,
        &segments,
        cancellation,
        session,
        false,
        Some(&segment_writers),
        None,
    )
    .map_err(&mut retain_failure)?;
    for (segment, writer) in segments.iter().zip(&segment_writers) {
        let file = open_file_child(&canonical, canonical_path, OsStr::new(&segment.name))
            .map_err(|_| retain_failure(OperationFailureCode::ValidationFailed))?;
        verify_bound_file(writer, &file, &canonical_path.join(&segment.name))
            .map_err(&mut retain_failure)?;
        let identity = handle_identity(&file)
            .ok_or_else(|| retain_failure(OperationFailureCode::UnsupportedCapability))?;
        let relative_path = vec![
            super::encode_os_name(bundle_name),
            super::encode_os_name(canonical_name),
            super::encode_os_name(OsStr::new(&segment.name)),
        ];
        record_verified_journal_artifact(
            &mut journal,
            &relative_path,
            regular_file_artifact_evidence(identity, &file, segment.size, segment.sha256),
        )
        .map_err(&mut retain_failure)?;
    }
    mount
        .verify_child(&canonical, canonical_path)
        .and_then(|()| mount.verify_child(&bundle, bundle_path))
        .map_err(&mut retain_failure)?;
    sync_direct_directory(
        &canonical,
        canonical_path,
        #[cfg(test)]
        state.test_failpoint,
        #[cfg(test)]
        super::SplitTestFailpoint::DirectFailSegmentDirectorySync,
    )
    .and_then(|()| sync_directory(&bundle, bundle_path))
    .and_then(|()| sync_directory(&state.destination_parent, parent_path))
    .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
    #[cfg(test)]
    direct_test_process_loss_checkpoint(state.test_failpoint, "segments-directory-synced");
    #[cfg(test)]
    direct_test_request_cancellation(
        state,
        session,
        super::SplitTestFailpoint::DirectCancelAfterSegmentsSync,
    );
    #[cfg(test)]
    if direct_test_interruption_requested(
        state,
        super::SplitTestFailpoint::DirectInterruptionAfterSegmentsSync,
    ) {
        return Err(retain_failure(OperationFailureCode::PublicationFailed));
    }

    check_cancelled(session).map_err(&mut retain_failure)?;
    mount
        .verify_child(&bundle, bundle_path)
        .map_err(&mut retain_failure)?;
    let mut manifest_file = create_file_exclusive(&bundle, bundle_path, manifest_name)
        .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
    let manifest_created_identity = handle_identity(&manifest_file)
        .ok_or_else(|| retain_failure(OperationFailureCode::UnsupportedCapability))?;
    record_created_journal_artifact(
        &mut journal,
        &manifest_relative,
        regular_file_artifact_evidence(
            manifest_created_identity,
            &manifest_file,
            0,
            Sha256Digest::digest(&[]),
        ),
    )
    .map_err(&mut retain_failure)?;
    mount
        .verify_child(&bundle, bundle_path)
        .map_err(&mut retain_failure)?;
    manifest_file
        .write_all(&manifest_bytes)
        .map_err(|error| retain_failure(direct_write_failure(&error)))?;
    mount
        .verify_child(&bundle, bundle_path)
        .map_err(&mut retain_failure)?;
    sync_direct_file(
        &manifest_file,
        #[cfg(test)]
        state.test_failpoint,
        #[cfg(test)]
        super::SplitTestFailpoint::DirectFailManifestFileSync,
    )
    .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
    #[cfg(test)]
    direct_test_process_loss_checkpoint(state.test_failpoint, "manifest-file-synced");
    mount
        .verify_child(&bundle, bundle_path)
        .and_then(|()| mount.verify_child(&canonical, canonical_path))
        .map_err(&mut retain_failure)?;
    sync_direct_directory(
        &bundle,
        bundle_path,
        #[cfg(test)]
        state.test_failpoint,
        #[cfg(test)]
        super::SplitTestFailpoint::DirectFailManifestDirectorySync,
    )
    .and_then(|()| sync_directory(&state.destination_parent, parent_path))
    .map_err(|_| retain_failure(OperationFailureCode::WriteFailed))?;
    #[cfg(test)]
    direct_test_process_loss_checkpoint(state.test_failpoint, "manifest-directory-synced");
    #[cfg(test)]
    direct_test_request_cancellation(
        state,
        session,
        super::SplitTestFailpoint::DirectCancelAfterManifestSync,
    );
    #[cfg(test)]
    if direct_test_interruption_requested(
        state,
        super::SplitTestFailpoint::DirectInterruptionAfterManifestEntrySync,
    ) {
        return Err(retain_failure(OperationFailureCode::PublicationFailed));
    }
    verify_output_contents(
        snapshot,
        state.source_sha256,
        &bundle,
        bundle_path,
        &canonical,
        canonical_path,
        &manifest_bytes,
        &segments,
        cancellation,
        session,
        true,
        Some(&segment_writers),
        Some(&manifest_file),
    )
    .map_err(&mut retain_failure)?;
    let manifest_identity = handle_identity(&manifest_file)
        .ok_or_else(|| retain_failure(OperationFailureCode::UnsupportedCapability))?;
    record_verified_journal_artifact(
        &mut journal,
        &manifest_relative,
        regular_file_artifact_evidence(
            manifest_identity,
            &manifest_file,
            manifest_bytes.len() as u64,
            manifest_sha256,
        ),
    )
    .map_err(&mut retain_failure)?;
    journal
        .append(super::JournalPhase::Verified, |record| {
            record.manifest_sha256 = Some(manifest_sha256.to_hex());
        })
        .map_err(&mut retain_failure)?;
    #[cfg(test)]
    direct_test_process_loss_checkpoint(state.test_failpoint, "verified-journal-synced");
    publication_state.set(SplitPublicationState::CompleteUnreceipted);
    verify_source(state, cancellation).map_err(&mut retain_failure)?;
    mount
        .verify_parent(&state.destination_parent, parent_path)
        .map_err(&mut retain_failure)?;
    #[cfg(test)]
    if direct_test_interruption_requested(
        state,
        super::SplitTestFailpoint::DirectInterruptionAfterManifestVerification,
    ) {
        return Err(retain_failure(OperationFailureCode::PublicationFailed));
    }

    if snapshot.layout == crate::split_manifest::SplitLayout::Canonical {
        mount
            .verify_child(&canonical, canonical_path)
            .map_err(&mut retain_failure)?;
        #[cfg(any(test, debug_assertions))]
        let finalization = match state.test_failpoint {
            Some(
                super::SplitTestFailpoint::DirectFailArchiveAttributeRead
                    | super::SplitTestFailpoint::DirectFailArchiveOutcomeJournalAppend
                | super::SplitTestFailpoint::DirectFailArchiveAttributeReadAndFinalizationDirectorySync,
            ) => Err(
                crate::split_finalization::CancellableSplitFinalizationError::Finalization(
                    crate::split_finalization::SplitFinalizationError::for_qualification_test(
                        crate::split_finalization::SplitFinalizationErrorCode::AttributeReadFailed,
                        true,
                    ),
                ),
            ),
            Some(super::SplitTestFailpoint::DirectFailArchiveAttributeSet) => Err(
                crate::split_finalization::CancellableSplitFinalizationError::Finalization(
                    crate::split_finalization::SplitFinalizationError::for_qualification_test(
                        crate::split_finalization::SplitFinalizationErrorCode::AttributeSetFailed,
                        true,
                    ),
                ),
            ),
            Some(super::SplitTestFailpoint::DirectFailArchiveAttributeReadback) => Err(
                crate::split_finalization::CancellableSplitFinalizationError::Finalization(
                    crate::split_finalization::SplitFinalizationError::for_qualification_test(
                        crate::split_finalization::SplitFinalizationErrorCode::AttributeReadbackFailed,
                        true,
                    ),
                ),
            ),
            Some(super::SplitTestFailpoint::DirectFailArchiveIntegrity) => Err(
                crate::split_finalization::CancellableSplitFinalizationError::Finalization(
                    crate::split_finalization::SplitFinalizationError::for_qualification_test(
                        crate::split_finalization::SplitFinalizationErrorCode::InvalidSplitSet,
                        false,
                    ),
                ),
            ),
            _ => crate::split_finalization::finalize_split_directory_with_cancellation(
                canonical_path,
                cancellation,
            ),
        };
        #[cfg(not(any(test, debug_assertions)))]
        let finalization = crate::split_finalization::finalize_split_directory_with_cancellation(
            canonical_path,
            cancellation,
        );
        match finalization {
            Ok(status) => {
                archive_attribute_status.set(Some(status));
                journal
                    .append(super::JournalPhase::Verified, |record| {
                        record.archive_outcome = Some(super::JournalArchiveOutcome::Status(
                            journal_archive_status(status),
                        ));
                    })
                    .map_err(|_| retain_failure(OperationFailureCode::PublicationUncertain))?;
            }
            Err(crate::split_finalization::CancellableSplitFinalizationError::Cancelled) => {
                let code = check_cancelled(session)
                    .err()
                    .unwrap_or(OperationFailureCode::Cancelled);
                return Err(retain_failure(code));
            }
            Err(crate::split_finalization::CancellableSplitFinalizationError::Finalization(
                error,
            )) => {
                let code = error.code();
                let attribute_only = archive_attribute_failure_is_non_integrity(
                    code,
                    error.manifest_consistency_verified(),
                );
                if attribute_only {
                    use crate::split_finalization::{
                        SplitArchiveAttributeStatus as Status, SplitFinalizationErrorCode as Code,
                    };
                    archive_attribute_status.set(Some(match code {
                        Code::AttributeReadFailed => Status::AttributeReadFailed,
                        Code::AttributeSetFailed => Status::AttributeSetFailed,
                        Code::AttributeReadbackFailed => Status::AttributeReadbackFailed,
                        Code::InvalidSplitSet | Code::DestinationChanged => {
                            unreachable!("integrity failures are not attribute-only")
                        }
                    }));
                }
                #[cfg(test)]
                let archive_outcome_result = if state.test_failpoint
                    == Some(super::SplitTestFailpoint::DirectFailArchiveOutcomeJournalAppend)
                {
                    journal.append_with_file_sync_failure_for_test(
                        super::JournalPhase::Verified,
                        |record| {
                            record.archive_outcome = Some(super::JournalArchiveOutcome::Failure(
                                journal_archive_failure(code),
                            ));
                        },
                    )
                } else {
                    journal.append(super::JournalPhase::Verified, |record| {
                        record.archive_outcome = Some(super::JournalArchiveOutcome::Failure(
                            journal_archive_failure(code),
                        ));
                    })
                };
                #[cfg(not(test))]
                let archive_outcome_result =
                    journal.append(super::JournalPhase::Verified, |record| {
                        record.archive_outcome = Some(super::JournalArchiveOutcome::Failure(
                            journal_archive_failure(code),
                        ));
                    });
                archive_outcome_result
                    .map_err(|_| retain_failure(OperationFailureCode::PublicationUncertain))?;
                if !attribute_only {
                    return Err(retain_failure(archive_failure_code(code)));
                }
            }
        }
        #[cfg(test)]
        direct_test_process_loss_checkpoint(state.test_failpoint, "archive-outcome-journal-synced");
    }
    mount
        .verify_child(&canonical, canonical_path)
        .and_then(|()| mount.verify_child(&bundle, bundle_path))
        .map_err(&mut retain_failure)?;
    sync_direct_directory(
        &canonical,
        canonical_path,
        #[cfg(test)]
        state.test_failpoint,
        #[cfg(test)]
        super::SplitTestFailpoint::DirectFailFinalizationDirectorySync,
    )
    .and_then(|()| sync_directory(&bundle, bundle_path))
    .and_then(|()| sync_directory(&state.destination_parent, parent_path))
    .map_err(|_| retain_failure(OperationFailureCode::PublicationUncertain))?;
    #[cfg(test)]
    direct_test_process_loss_checkpoint(state.test_failpoint, "finalization-directories-synced");
    #[cfg(test)]
    direct_test_request_cancellation(
        state,
        session,
        super::SplitTestFailpoint::DirectCancelAfterFinalizationSync,
    );
    verify_output_contents(
        snapshot,
        state.source_sha256,
        &bundle,
        bundle_path,
        &canonical,
        canonical_path,
        &manifest_bytes,
        &segments,
        cancellation,
        session,
        true,
        None,
        None,
    )
    .map_err(&mut retain_failure)?;
    verify_source(state, cancellation).map_err(&mut retain_failure)?;
    #[cfg(test)]
    direct_test_request_cancellation(
        state,
        session,
        super::SplitTestFailpoint::DirectCancelBeforeReceiptCommitAdmission,
    );
    check_cancelled(session).map_err(&mut retain_failure)?;
    #[cfg(test)]
    if direct_test_interruption_requested(
        state,
        super::SplitTestFailpoint::DirectInterruptionBeforeReceiptAdmission,
    ) {
        return Err(retain_failure(OperationFailureCode::PublicationFailed));
    }

    milestones.push(OperationMilestone::Validated);
    session.record_milestone(OperationMilestone::Validated);
    let cancellation_probe = || {
        session.cancellation_requested().unwrap_or(true)
            || cancellation.is_some_and(|handle| handle.is_cancelled())
    };
    let receipt_lock = acquire_direct_receipt_lock(
        &state.destination_parent,
        parent_path,
        &destination_lock,
        session,
    )
    .map_err(&mut retain_failure)?;
    #[cfg(test)]
    direct_test_request_cancellation(
        state,
        session,
        super::SplitTestFailpoint::DirectCancelAfterReceiptLockAcquisition,
    );
    let previous_receipt = state
        .trust_store
        .lookup_for_recovery(&manifest_sha256, &cancellation_probe)
        .map_err(|_| {
            retain_failure(if cancellation_probe() {
                OperationFailureCode::Cancelled
            } else {
                OperationFailureCode::SplitTrustUnavailable
            })
        })?;
    check_cancelled(session).map_err(&mut retain_failure)?;
    let predecessor = previous_receipt
        .as_ref()
        .map_or(0, SplitTrustReceipt::predecessor_revision);
    let mut receipt_evidence = initial_receipt_evidence(
        previous_receipt.as_ref(),
        snapshot.source.size(),
        state.source_sha256,
        manifest_sha256,
    );
    journal
        .append(super::JournalPhase::Verified, |record| {
            record.receipt_evidence = Some(receipt_evidence.clone());
        })
        .map_err(&mut retain_failure)?;
    receipt_lock
        .validate(&state.destination_parent, &destination_lock, parent_path)
        .map_err(&mut retain_failure)?;
    destination_lock
        .validate(
            &state.destination_parent,
            state.destination_parent_identity,
            parent_path,
        )
        .map_err(&mut retain_failure)?;
    if previous_receipt
        .as_ref()
        .is_some_and(|receipt| !receipt.is_revoked())
    {
        let validation = run_receipt_validation(
            state.trust_store,
            &manifest_sha256,
            &cancellation_probe,
            &mut |receipt_result, validation_state, _locked_store| {
                if validation_state != DirectReceiptValidationState::Serialized {
                    receipt_evidence.observed_state =
                        super::JournalReceiptObservedState::Unavailable;
                    receipt_evidence.confirmation = super::JournalReceiptConfirmation::Uncertain;
                    let _ = journal.append(super::JournalPhase::Uncertain, |record| {
                        record.receipt_evidence = Some(receipt_evidence.clone());
                    });
                    let mut result = uncertain_receipt_validation_failure(true);
                    result.archive_attribute_status = archive_attribute_status.get();
                    return Err(result);
                }

                let current = match receipt_result {
                    Ok(Some(receipt))
                        if receipt_matches_source(
                            &receipt,
                            snapshot.source.size(),
                            state.source_sha256,
                            manifest_sha256,
                        ) =>
                    {
                        receipt
                    }
                    Ok(receipt) => {
                        receipt_evidence.observed_state = observed_receipt_state(
                            receipt.as_ref(),
                            snapshot.source.size(),
                            state.source_sha256,
                            manifest_sha256,
                        );
                        receipt_evidence.observed_revision = receipt
                            .as_ref()
                            .map(SplitTrustReceipt::predecessor_revision);
                        receipt_evidence.confirmation = super::JournalReceiptConfirmation::Rejected;
                        let journal_result =
                            journal.append(super::JournalPhase::ReceiptCommitRejected, |record| {
                                record.receipt_evidence = Some(receipt_evidence.clone());
                            });
                        let mut result = failure(
                            if journal_result.is_err() {
                                OperationFailureCode::PublicationUncertain
                            } else {
                                OperationFailureCode::SplitTrustUnavailable
                            },
                            true,
                        );
                        result.publication_state = SplitPublicationState::CompleteUnreceipted;
                        result.archive_attribute_status = archive_attribute_status.get();
                        return Err(result);
                    }
                    Err(_) => {
                        receipt_evidence.observed_state =
                            super::JournalReceiptObservedState::Unavailable;
                        receipt_evidence.confirmation =
                            super::JournalReceiptConfirmation::Uncertain;
                        let _ = journal.append(super::JournalPhase::Uncertain, |record| {
                            record.receipt_evidence = Some(receipt_evidence.clone());
                        });
                        let mut result = uncertain_receipt_validation_failure(true);
                        result.archive_attribute_status = archive_attribute_status.get();
                        return Err(result);
                    }
                };

                if let Err(code) = verify_source(state, cancellation)
                    .and_then(|()| {
                        verify_output_contents(
                            snapshot,
                            state.source_sha256,
                            &bundle,
                            bundle_path,
                            &canonical,
                            canonical_path,
                            &manifest_bytes,
                            &segments,
                            cancellation,
                            session,
                            true,
                            Some(&segment_writers),
                            Some(&manifest_file),
                        )
                    })
                    .and_then(|()| {
                        receipt_lock.validate(
                            &state.destination_parent,
                            &destination_lock,
                            parent_path,
                        )
                    })
                    .and_then(|()| {
                        destination_lock.validate(
                            &state.destination_parent,
                            state.destination_parent_identity,
                            parent_path,
                        )
                    })
                    .and_then(|()| mount.verify_parent(&state.destination_parent, parent_path))
                {
                    let mut result = failure(code, true);
                    result.publication_state = SplitPublicationState::CompleteUnreceipted;
                    result.archive_attribute_status = archive_attribute_status.get();
                    return Err(result);
                }

                receipt_evidence.observed_state = super::JournalReceiptObservedState::Active;
                receipt_evidence.observed_revision = Some(current.predecessor_revision());
                receipt_evidence.confirmation = super::JournalReceiptConfirmation::ExistingActive;
                if journal
                    .append(super::JournalPhase::Verified, |record| {
                        record.receipt_evidence = Some(receipt_evidence.clone());
                    })
                    .is_err()
                {
                    let mut result = uncertain_receipt_validation_failure(true);
                    result.archive_attribute_status = archive_attribute_status.get();
                    return Err(result);
                }
                #[cfg(test)]
                if direct_test_interruption_requested(
                    state,
                    super::SplitTestFailpoint::DirectCancelBeforeExistingReceiptCompletion,
                ) {
                    let _ = session.cancel();
                }
                if cancellation_probe() {
                    let mut result = failure(OperationFailureCode::Cancelled, true);
                    result.receipt_state = SplitReceiptCommitState::ConfirmedCommitted;
                    result.publication_state = SplitPublicationState::SourceBackedQualified;
                    result.receipt_attribution = SplitReceiptAttribution::ExistingActiveReceipt;
                    result.archive_attribute_status = archive_attribute_status.get();
                    return Err(result);
                }
                if journal
                    .append(super::JournalPhase::Completed, |record| {
                        record.receipt_evidence = Some(receipt_evidence.clone());
                    })
                    .is_err()
                {
                    let mut result = uncertain_receipt_validation_failure(true);
                    result.archive_attribute_status = archive_attribute_status.get();
                    return Err(result);
                }
                #[cfg(test)]
                if direct_test_interruption_requested(
                    state,
                    super::SplitTestFailpoint::DirectCancelAfterExistingReceiptJournalCompletion,
                ) {
                    let _ = session.cancel();
                }
                if !session.begin_completion().unwrap_or(false) {
                    let mut result = failure(OperationFailureCode::Cancelled, true);
                    result.receipt_state = SplitReceiptCommitState::ConfirmedCommitted;
                    result.publication_state = SplitPublicationState::SourceBackedQualified;
                    result.receipt_attribution = SplitReceiptAttribution::ExistingActiveReceipt;
                    result.archive_attribute_status = archive_attribute_status.get();
                    return Err(result);
                }
                Ok(DirectSuccess {
                    outcome: OperationOutcome::SplitCreated,
                    receipt_state: SplitReceiptCommitState::ConfirmedCommitted,
                    publication_state: SplitPublicationState::SourceBackedQualified,
                    receipt_attribution: SplitReceiptAttribution::ExistingActiveReceipt,
                    archive_attribute_status: archive_attribute_status.get(),
                    journal_created: true,
                })
            },
        );

        return match validation {
            ReceiptValidationRun::Invoked {
                action_result: Ok(success),
                writer_result: Ok(()),
            } => Ok(success),
            ReceiptValidationRun::Invoked {
                action_result: Err(result),
                writer_result: Ok(()),
            } => Err(result),
            ReceiptValidationRun::NotInvoked if cancellation_probe() => {
                let mut result = failure(OperationFailureCode::Cancelled, true);
                result.publication_state = SplitPublicationState::CompleteUnreceipted;
                result.archive_attribute_status = archive_attribute_status.get();
                Err(result)
            }
            ReceiptValidationRun::NotInvoked
            | ReceiptValidationRun::Repeated
            | ReceiptValidationRun::Invoked {
                writer_result: Err(_),
                ..
            } => {
                let mut result = uncertain_receipt_validation_failure(true);
                result.archive_attribute_status = archive_attribute_status.get();
                Err(result)
            }
        };
    }

    check_cancelled(session).map_err(&mut retain_failure)?;
    verify_source(state, cancellation).map_err(&mut retain_failure)?;
    verify_output_contents(
        snapshot,
        state.source_sha256,
        &bundle,
        bundle_path,
        &canonical,
        canonical_path,
        &manifest_bytes,
        &segments,
        cancellation,
        session,
        true,
        Some(&segment_writers),
        Some(&manifest_file),
    )
    .map_err(&mut retain_failure)?;
    receipt_lock
        .validate(&state.destination_parent, &destination_lock, parent_path)
        .map_err(&mut retain_failure)?;
    destination_lock
        .validate(
            &state.destination_parent,
            state.destination_parent_identity,
            parent_path,
        )
        .map_err(&mut retain_failure)?;
    mount
        .verify_parent(&state.destination_parent, parent_path)
        .map_err(&mut retain_failure)?;
    check_cancelled(session).map_err(&mut retain_failure)?;
    if !session
        .begin_receipt_commit()
        .map_err(&mut retain_failure)?
    {
        return Err(retain_failure(OperationFailureCode::Cancelled));
    }
    #[cfg(test)]
    direct_test_process_loss_checkpoint(state.test_failpoint, "receipt-admitted");
    #[cfg(test)]
    let cancellation_after_admission = cancellation;
    // The transaction has crossed its cancellation cutoff. Do not let later
    // validation accidentally poll the caller's handle.
    let cancellation: Option<&CancellationHandle> = None;
    receipt_evidence.admission = super::JournalReceiptAdmission::Admitted;
    journal
        .append(super::JournalPhase::ReceiptCommitStarted, |record| {
            record.receipt_evidence = Some(receipt_evidence.clone());
        })
        .map_err(|_| retain_failure(OperationFailureCode::PublicationUncertain))?;
    #[cfg(test)]
    direct_test_process_loss_checkpoint(
        state.test_failpoint,
        "receipt-commit-started-journal-synced",
    );
    #[cfg(test)]
    if direct_test_interruption_requested(
        state,
        super::SplitTestFailpoint::DirectCancelAfterReceiptCommitAdmission,
    ) {
        cancellation_after_admission
            .expect("receipt-admission cancellation test requires a handle")
            .cancel();
    }
    #[cfg(test)]
    if direct_test_interruption_requested(
        state,
        super::SplitTestFailpoint::DirectInterruptionAfterReceiptCommitStarted,
    ) {
        return Err(retain_failure(OperationFailureCode::PublicationFailed));
    }

    let receipt =
        SplitTrustReceipt::new(manifest_sha256, snapshot.source.size(), state.source_sha256)
            .with_predecessor_revision(predecessor);
    let mut receipt_state = SplitReceiptCommitState::Uncertain;
    let mut commit_failure = None;
    let mut committed = false;
    receipt_attribution.set(SplitReceiptAttribution::Uncertain);
    publication_state.set(SplitPublicationState::ReceiptUncertain);
    let commit_result = state.trust_store.issue_with_commit_state(
        receipt,
        &mut |issue_result, receipt_lookup, locked_store, serialized| {
            receipt_evidence.issue_result = match issue_result {
                Ok(()) => super::JournalReceiptIssueResult::Issued,
                Err(SplitTrustStoreError::StaleEvidence) => {
                    super::JournalReceiptIssueResult::StaleEvidence
                }
                Err(_) => super::JournalReceiptIssueResult::Failed,
            };
            receipt_evidence.observed_state = match &receipt_lookup {
                Ok(receipt) => observed_receipt_state(
                    receipt.as_ref(),
                    snapshot.source.size(),
                    state.source_sha256,
                    manifest_sha256,
                ),
                Err(_) => super::JournalReceiptObservedState::Unavailable,
            };
            let observed_receipt = receipt_lookup.as_ref().ok().and_then(Option::as_ref);
            receipt_evidence.observed_revision =
                observed_receipt.map(SplitTrustReceipt::predecessor_revision);
            let active_receipt = observed_receipt.filter(|receipt| {
                receipt_matches_source(
                    receipt,
                    snapshot.source.size(),
                    state.source_sha256,
                    manifest_sha256,
                )
            });
            let expected_revision = predecessor.checked_add(1);
            let current_attempt_committed = issue_result.is_ok()
                && active_receipt.is_some_and(|receipt| {
                    Some(receipt.predecessor_revision()) == expected_revision
                });
            let competing_receipt_active =
                matches!(issue_result, Err(SplitTrustStoreError::StaleEvidence))
                    && active_receipt
                        .is_some_and(|receipt| receipt.predecessor_revision() > predecessor);
            if !serialized || locked_store.is_none() {
                receipt_state = SplitReceiptCommitState::Uncertain;
                publication_state.set(SplitPublicationState::ReceiptUncertain);
                receipt_attribution.set(SplitReceiptAttribution::Uncertain);
                receipt_evidence.confirmation = super::JournalReceiptConfirmation::Uncertain;
                commit_failure = Some(OperationFailureCode::PublicationUncertain);
                let _ = journal.append(super::JournalPhase::Uncertain, |record| {
                    record.receipt_evidence = Some(receipt_evidence.clone());
                });
                return Err(SplitTrustStoreError::Unavailable);
            }

            if competing_receipt_active {
                receipt_state = SplitReceiptCommitState::ConfirmedCommitted;
                receipt_attribution.set(SplitReceiptAttribution::ExistingActiveReceipt);
                receipt_evidence.confirmation = super::JournalReceiptConfirmation::CompetingWriter;
            } else if current_attempt_committed {
                receipt_state = SplitReceiptCommitState::ConfirmedCommitted;
                receipt_attribution.set(SplitReceiptAttribution::ConfirmedAfterIssueAttempt);
                receipt_evidence.confirmation = super::JournalReceiptConfirmation::CurrentAttempt;
                #[cfg(test)]
                direct_test_process_loss_checkpoint(
                    state.test_failpoint,
                    "receipt-store-committed",
                );
            } else if matches!(issue_result, Err(SplitTrustStoreError::StaleEvidence))
                && receipt_lookup.is_ok()
            {
                receipt_state = SplitReceiptCommitState::ConfirmedUncommitted;
                publication_state.set(SplitPublicationState::CompleteUnreceipted);
                receipt_attribution.set(SplitReceiptAttribution::NotAttempted);
                receipt_evidence.confirmation = super::JournalReceiptConfirmation::Rejected;
                commit_failure = Some(OperationFailureCode::SplitTrustUnavailable);
                #[cfg(test)]
                let rejection_journal_sync_failed = direct_test_interruption_requested(
                    state,
                    super::SplitTestFailpoint::DirectFailJournalAfterReceiptRejected,
                );
                #[cfg(test)]
                let rejection_journal_result = if rejection_journal_sync_failed {
                    journal.append_with_file_sync_failure_for_test(
                        super::JournalPhase::ReceiptCommitRejected,
                        |record| record.receipt_evidence = Some(receipt_evidence.clone()),
                    )
                } else {
                    journal.append(super::JournalPhase::ReceiptCommitRejected, |record| {
                        record.receipt_evidence = Some(receipt_evidence.clone());
                    })
                };
                #[cfg(not(test))]
                let rejection_journal_result =
                    journal.append(super::JournalPhase::ReceiptCommitRejected, |record| {
                        record.receipt_evidence = Some(receipt_evidence.clone());
                    });
                if rejection_journal_result.is_err() {
                    commit_failure = Some(OperationFailureCode::PublicationUncertain);
                }
                return Err(SplitTrustStoreError::Unavailable);
            } else {
                receipt_state = SplitReceiptCommitState::Uncertain;
                publication_state.set(SplitPublicationState::ReceiptUncertain);
                receipt_attribution.set(SplitReceiptAttribution::Uncertain);
                receipt_evidence.confirmation = super::JournalReceiptConfirmation::Uncertain;
                commit_failure = Some(OperationFailureCode::PublicationUncertain);
                let _ = journal.append(super::JournalPhase::Uncertain, |record| {
                    record.receipt_evidence = Some(receipt_evidence.clone());
                });
                return Err(SplitTrustStoreError::Unavailable);
            }

            if verify_output_contents(
                snapshot,
                state.source_sha256,
                &bundle,
                bundle_path,
                &canonical,
                canonical_path,
                &manifest_bytes,
                &segments,
                cancellation,
                session,
                true,
                Some(&segment_writers),
                Some(&manifest_file),
            )
            .is_err()
            {
                publication_state.set(SplitPublicationState::ReceiptUncertain);
                commit_failure = Some(OperationFailureCode::PublicationUncertain);
                let _ = journal.append(super::JournalPhase::Uncertain, |record| {
                    record.receipt_evidence = Some(receipt_evidence.clone());
                });
                return Err(SplitTrustStoreError::Unavailable);
            }
            if receipt_lock
                .validate(&state.destination_parent, &destination_lock, parent_path)
                .is_err()
                || destination_lock
                    .validate(
                        &state.destination_parent,
                        state.destination_parent_identity,
                        parent_path,
                    )
                    .is_err()
            {
                publication_state.set(SplitPublicationState::ReceiptUncertain);
                commit_failure = Some(OperationFailureCode::PublicationUncertain);
                let _ = journal.append(super::JournalPhase::Uncertain, |record| {
                    record.receipt_evidence = Some(receipt_evidence.clone());
                });
                return Err(SplitTrustStoreError::Unavailable);
            }
            #[cfg(test)]
            let journal_append_failed = direct_test_interruption_requested(
                state,
                super::SplitTestFailpoint::DirectFailJournalAfterReceiptConfirmed,
            );
            #[cfg(not(test))]
            let journal_append_failed = false;
            if journal_append_failed
                || journal
                    .append(super::JournalPhase::ReceiptCommitted, |record| {
                        record.receipt_evidence = Some(receipt_evidence.clone());
                    })
                    .is_err()
            {
                publication_state.set(SplitPublicationState::ReceiptUncertain);
                commit_failure = Some(OperationFailureCode::PublicationUncertain);
                return Err(SplitTrustStoreError::Unavailable);
            }
            #[cfg(test)]
            direct_test_process_loss_checkpoint(
                state.test_failpoint,
                "receipt-committed-journal-synced",
            );
            if journal
                .append(super::JournalPhase::Completed, |_| {})
                .is_err()
            {
                publication_state.set(SplitPublicationState::ReceiptUncertain);
                commit_failure = Some(OperationFailureCode::PublicationUncertain);
                return Err(SplitTrustStoreError::Unavailable);
            }
            #[cfg(test)]
            direct_test_process_loss_checkpoint(state.test_failpoint, "completed-journal-synced");
            committed = true;
            Ok(())
        },
    );
    if !committed || commit_result.is_err() {
        let mut failure = DirectFailure {
            code: commit_failure.unwrap_or(OperationFailureCode::PublicationUncertain),
            receipt_state,
            publication_state: publication_state.get(),
            receipt_attribution: receipt_attribution.get(),
            archive_attribute_status: archive_attribute_status.get(),
            journal_created: true,
        };
        if receipt_state == SplitReceiptCommitState::Uncertain {
            failure.publication_state = SplitPublicationState::ReceiptUncertain;
            failure.receipt_attribution = SplitReceiptAttribution::Uncertain;
        }
        return Err(failure);
    }
    publication_state.set(SplitPublicationState::SourceBackedQualified);
    milestones.push(OperationMilestone::ReceiptCommitted);
    session.record_milestone(OperationMilestone::ReceiptCommitted);
    Ok(DirectSuccess {
        outcome: OperationOutcome::SplitCreated,
        receipt_state,
        publication_state: publication_state.get(),
        receipt_attribution: receipt_attribution.get(),
        archive_attribute_status: archive_attribute_status.get(),
        journal_created: true,
    })
}

fn failure(code: OperationFailureCode, journal_created: bool) -> DirectFailure {
    DirectFailure {
        code,
        receipt_state: SplitReceiptCommitState::NotAttempted,
        publication_state: SplitPublicationState::NotVisible,
        receipt_attribution: SplitReceiptAttribution::NotAttempted,
        archive_attribute_status: None,
        journal_created,
    }
}

enum ReceiptValidationRun<T> {
    NotInvoked,
    Repeated,
    Invoked {
        action_result: Result<T, DirectFailure>,
        writer_result: Result<(), crate::split_trust::SplitTrustStoreError>,
    },
}

/// Describes whether receipt validation ran under the trust store's writer lock.
/// The callback's separate lock signals are accepted only when both agree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirectReceiptValidationState {
    Unavailable,
    Serialized,
}

impl DirectReceiptValidationState {
    fn from_writer_signals(serialized: bool, locked_store_present: bool) -> Self {
        match (serialized, locked_store_present) {
            (true, true) => Self::Serialized,
            _ => Self::Unavailable,
        }
    }
}

type DirectReceiptValidationAction<'a, T> = dyn FnMut(
        Result<
            Option<crate::split_trust::SplitTrustReceipt>,
            crate::split_trust::SplitTrustStoreError,
        >,
        DirectReceiptValidationState,
        Option<&dyn crate::split_trust::SplitTrustStore>,
    ) -> Result<T, DirectFailure>
    + 'a;

/// Separates the operation decision from a trust writer's lock and I/O result.
fn run_receipt_validation<T>(
    trust_store: &dyn crate::split_trust::SplitTrustWriter,
    manifest_sha256: &Sha256Digest,
    is_cancelled: &dyn Fn() -> bool,
    action: &mut DirectReceiptValidationAction<'_, T>,
) -> ReceiptValidationRun<T> {
    let mut callback_count = 0;
    let mut action_result = None;
    let writer_result = trust_store.with_receipt_validation(
        manifest_sha256,
        is_cancelled,
        &mut |receipt_result, locked_store, serialized| {
            callback_count += 1;
            if callback_count == 1 {
                action_result = Some(action(
                    receipt_result,
                    DirectReceiptValidationState::from_writer_signals(
                        serialized,
                        locked_store.is_some(),
                    ),
                    locked_store,
                ));
            }
            Ok(())
        },
    );

    match callback_count {
        0 => ReceiptValidationRun::NotInvoked,
        1 => ReceiptValidationRun::Invoked {
            action_result: action_result.expect("one callback stores one action result"),
            writer_result,
        },
        _ => ReceiptValidationRun::Repeated,
    }
}

fn uncertain_receipt_validation_failure(journal_created: bool) -> DirectFailure {
    let mut result = failure(OperationFailureCode::PublicationUncertain, journal_created);
    result.receipt_state = SplitReceiptCommitState::Uncertain;
    result.publication_state = SplitPublicationState::ReceiptUncertain;
    result.receipt_attribution = SplitReceiptAttribution::Uncertain;
    result
}

#[cfg(test)]
const DIRECT_PROCESS_LOSS_CHECKPOINT_ENV: &str =
    crate::split_trust::DIRECT_PROCESS_LOSS_CHECKPOINT_ENV;
#[cfg(test)]
const DIRECT_PROCESS_LOSS_MARKER_ENV: &str = crate::split_trust::DIRECT_PROCESS_LOSS_MARKER_ENV;

#[cfg(test)]
fn direct_test_interruption_requested(
    state: &super::SplitPlanState<'_>,
    failpoint: super::SplitTestFailpoint,
) -> bool {
    state.test_failpoint == Some(failpoint)
}

/// Blocks a test child at a durable transition so the parent can terminate it
/// before the transaction unwinds.
#[cfg(test)]
fn direct_test_process_loss_checkpoint(
    test_failpoint: Option<super::SplitTestFailpoint>,
    checkpoint: &str,
) {
    if test_failpoint != Some(super::SplitTestFailpoint::DirectProcessLossAtCheckpoint) {
        return;
    }
    crate::split_trust::direct_test_process_loss_checkpoint(checkpoint);
}

#[cfg(test)]
fn direct_test_request_cancellation(
    state: &super::SplitPlanState<'_>,
    session: &OperationSession,
    failpoint: super::SplitTestFailpoint,
) {
    if direct_test_interruption_requested(state, failpoint) {
        assert!(
            session.cancel(),
            "cancellation must precede receipt admission"
        );
    }
}

fn classify_existing_destination(
    policy: super::ConflictPolicy,
    matches_source: bool,
    contains_qualified_set: bool,
) -> Result<OperationOutcome, OperationFailureCode> {
    if matches_source {
        return Ok(OperationOutcome::AlreadyUpToDate);
    }
    match policy {
        super::ConflictPolicy::Skip if contains_qualified_set => Ok(OperationOutcome::Skipped),
        super::ConflictPolicy::Replace => Err(OperationFailureCode::SplitReplacementUnsupported),
        super::ConflictPolicy::Fail | super::ConflictPolicy::Skip => {
            Err(OperationFailureCode::DestinationConflict)
        }
    }
}

fn direct_failure_result(
    failure: DirectFailure,
    milestones: Vec<OperationMilestone>,
    output: SplitOutputPaths,
    artifacts: Vec<OperationArtifact>,
    retained_storage_unknown: bool,
) -> OperationResult {
    OperationResult::split_failure(
        failure.code,
        milestones,
        output,
        failure.receipt_state,
        false,
        retained_storage_unknown,
        artifacts,
    )
    .with_direct_split_state(failure.publication_state, failure.receipt_attribution)
    .with_split_archive_attribute_status(failure.archive_attribute_status)
}

fn artifact_inventory_is_uncertain(
    artifact: &super::JournalArtifact,
    path_identity_matches: Option<bool>,
    path_identity_present: bool,
    parent_identity_matches: Option<bool>,
) -> bool {
    if parent_identity_matches != Some(true) {
        return true;
    }
    match artifact.state {
        super::ArtifactState::Planned => path_identity_present,
        super::ArtifactState::Created(_) | super::ArtifactState::Verified(_) => {
            path_identity_matches != Some(true)
        }
    }
}

fn collect_direct_artifacts(
    plan: &SplitPlan<'_>,
    publication_state: SplitPublicationState,
) -> (Vec<OperationArtifact>, bool) {
    let snapshot = &plan.snapshot;
    let state = &plan.state;
    let Some(parent_path) = snapshot.bundle_directory.parent() else {
        return (Vec::new(), true);
    };
    let Some(bundle_name) = snapshot.bundle_directory.file_name() else {
        return (Vec::new(), true);
    };
    let Some(journal_name) = state.direct_journal_name.as_deref() else {
        return (Vec::new(), true);
    };
    let journal_path = parent_path.join(journal_name);
    let Ok(journal) =
        open_direct_journal_writer(&state.destination_parent, parent_path, journal_name)
    else {
        return collect_untrusted_direct_artifacts(plan, parent_path, journal_name);
    };
    if journal.record.publication_kind != super::JournalPublicationKind::DirectFat32 {
        return collect_untrusted_direct_artifacts(plan, parent_path, journal_name);
    }

    let qualified = publication_state == SplitPublicationState::SourceBackedQualified;
    let parent_path_identity = crate::file_identity::path_identity(parent_path);
    let mut artifacts = Vec::with_capacity(journal.record.artifacts.len() + 8);
    let mut unknown = false;
    let journal_identity = handle_identity(&journal.file);
    let journal_path_identity = crate::file_identity::path_identity(&journal_path);
    let journal_matches = journal_identity
        .zip(journal_path_identity)
        .map(|(recorded, current)| recorded == current);
    let journal_metadata = journal.file.metadata().ok();
    let journal_parent_matches =
        parent_path_identity.map(|current| current == state.destination_parent_identity);
    let journal_retained = journal_matches == Some(true);
    if journal_matches != Some(true) || journal_parent_matches != Some(true) {
        unknown = true;
    }
    artifacts.push(OperationArtifact::from_split_inventory(
        SplitArtifactInventoryRecord {
            artifact_id: 0,
            parent_artifact_id: None,
            relative_name: std::path::PathBuf::from(journal_name),
            parent_identity: Some(state.destination_parent_identity),
            parent_identity_matches: journal_parent_matches,
            role: if journal_matches == Some(true) {
                OperationArtifactRole::SplitTransactionJournal
            } else {
                OperationArtifactRole::UncertainEntry
            },
            path: journal_path,
            identity: journal_identity,
            length: journal_matches
                .filter(|matches| *matches)
                .and_then(|_| journal_metadata.as_ref().map(|metadata| metadata.len())),
            sha256: None,
            recorded_length: journal_metadata.as_ref().map(|metadata| metadata.len()),
            recorded_sha256: None,
            path_identity_matches: journal_matches,
            path_identity: journal_path_identity,
            path_length: None,
            retained: journal_retained,
        },
    ));

    let mut artifact_ids = std::collections::HashMap::<Vec<String>, u64>::new();
    for (index, artifact) in journal.record.artifacts.iter().enumerate() {
        let Some(components) = artifact
            .relative_path_hex
            .iter()
            .map(|component| super::decode_os_name(component))
            .collect::<Option<Vec<_>>>()
        else {
            unknown = true;
            continue;
        };
        let mut path = parent_path.to_path_buf();
        for component in &components {
            path.push(component);
        }
        let relative_name = components
            .last()
            .map(std::path::PathBuf::from)
            .unwrap_or_default();
        let recorded_parent = super::parse_identity(&artifact.parent_identity);
        let parent_identity_matches = path
            .parent()
            .and_then(crate::file_identity::path_identity)
            .zip(recorded_parent)
            .map(|(current, expected)| current == expected);
        let evidence = match &artifact.state {
            super::ArtifactState::Planned => None,
            super::ArtifactState::Created(evidence) | super::ArtifactState::Verified(evidence) => {
                Some(evidence)
            }
        };
        let recorded_identity =
            evidence.and_then(|evidence| super::parse_identity(&evidence.identity));
        let path_identity = crate::file_identity::path_identity(&path);
        let path_identity_matches = recorded_identity
            .zip(path_identity)
            .map(|(recorded, current)| recorded == current);
        let metadata = fs::symlink_metadata(&path).ok();
        let current_length = metadata
            .as_ref()
            .filter(|metadata| metadata.file_type().is_file())
            .map(|metadata| metadata.len());
        let id = index as u64 + 1;
        let parent_components = artifact.relative_path_hex
            [..artifact.relative_path_hex.len().saturating_sub(1)]
            .to_vec();
        let parent_artifact_id = artifact_ids.get(&parent_components).copied();
        artifact_ids.insert(artifact.relative_path_hex.clone(), id);
        let is_root = components.len() == 1;
        let owned_match = path_identity_matches == Some(true);
        let role = if owned_match {
            if qualified {
                OperationArtifactRole::PublishedDestination
            } else if is_root || artifact.kind == super::ArtifactKind::Directory {
                OperationArtifactRole::ProvisionalDestination
            } else {
                OperationArtifactRole::StagedOutput
            }
        } else {
            OperationArtifactRole::UncertainEntry
        };
        let artifact_retained = !qualified && path_identity.is_some();
        if artifact_inventory_is_uncertain(
            artifact,
            path_identity_matches,
            path_identity.is_some(),
            parent_identity_matches,
        ) {
            unknown = true;
        }
        let recorded_length = evidence.and_then(|evidence| evidence.length);
        let recorded_sha256 = evidence
            .and_then(|evidence| evidence.sha256.as_deref())
            .and_then(|digest| Sha256Digest::parse_hex(digest).ok());
        artifacts.push(OperationArtifact::from_split_inventory(
            SplitArtifactInventoryRecord {
                artifact_id: id,
                parent_artifact_id,
                relative_name,
                parent_identity: recorded_parent,
                parent_identity_matches,
                role,
                path,
                identity: recorded_identity,
                length: if owned_match { current_length } else { None },
                sha256: None,
                recorded_length,
                recorded_sha256,
                path_identity_matches,
                path_identity,
                path_length: current_length,
                retained: artifact_retained,
            },
        ));
    }

    let (expected_children, malformed_paths) = expected_direct_children(&journal.record.artifacts);
    unknown |= malformed_paths;
    let mut next_artifact_id = journal.record.artifacts.len() as u64 + 1;
    let bundle_relative = vec![super::encode_os_name(bundle_name)];
    if fs::symlink_metadata(&snapshot.bundle_directory).is_ok() {
        let expected_identity =
            journal_artifact_identity(&journal.record.artifacts, &bundle_relative);
        match (
            expected_identity,
            open_directory_at(
                &state.destination_parent,
                bundle_name,
                &snapshot.bundle_directory,
            ),
        ) {
            (Some(expected), Ok(bundle)) if handle_identity(&bundle) == Some(expected) => {
                let names = expected_children
                    .get(&bundle_relative)
                    .cloned()
                    .unwrap_or_default();
                let parent_artifact_id = artifact_ids.get(&bundle_relative).copied();
                unknown |= append_unexpected_children(
                    &bundle,
                    &snapshot.bundle_directory,
                    expected,
                    parent_artifact_id,
                    &names,
                    &mut artifacts,
                    &mut next_artifact_id,
                );

                if let (Some(canonical_name), Some(canonical_path)) = (
                    snapshot.canonical_directory.file_name(),
                    Some(snapshot.canonical_directory.as_path()),
                ) {
                    let canonical_relative = vec![
                        super::encode_os_name(bundle_name),
                        super::encode_os_name(canonical_name),
                    ];
                    if fs::symlink_metadata(canonical_path).is_ok() {
                        let canonical_identity = journal_artifact_identity(
                            &journal.record.artifacts,
                            &canonical_relative,
                        );
                        match (
                            canonical_identity,
                            open_directory_at(&bundle, canonical_name, canonical_path),
                        ) {
                            (Some(expected), Ok(canonical))
                                if handle_identity(&canonical) == Some(expected) =>
                            {
                                let names = expected_children
                                    .get(&canonical_relative)
                                    .cloned()
                                    .unwrap_or_default();
                                let parent_artifact_id =
                                    artifact_ids.get(&canonical_relative).copied();
                                unknown |= append_unexpected_children(
                                    &canonical,
                                    canonical_path,
                                    expected,
                                    parent_artifact_id,
                                    &names,
                                    &mut artifacts,
                                    &mut next_artifact_id,
                                );
                            }
                            _ => unknown = true,
                        }
                    }
                }
            }
            _ => unknown = true,
        }
    }
    (artifacts, unknown)
}

fn expected_direct_children(
    journal_artifacts: &[super::JournalArtifact],
) -> (
    std::collections::HashMap<Vec<String>, std::collections::HashSet<std::ffi::OsString>>,
    bool,
) {
    let mut children = std::collections::HashMap::new();
    let mut unknown = false;
    for artifact in journal_artifacts {
        let Some(name_hex) = artifact.relative_path_hex.last() else {
            unknown = true;
            continue;
        };
        let Some(name) = super::decode_os_name(name_hex) else {
            unknown = true;
            continue;
        };
        let parent = artifact.relative_path_hex[..artifact.relative_path_hex.len() - 1].to_vec();
        children
            .entry(parent)
            .or_insert_with(std::collections::HashSet::new)
            .insert(name);
    }
    (children, unknown)
}

fn journal_artifact_identity(
    journal_artifacts: &[super::JournalArtifact],
    relative_path: &[String],
) -> Option<FileIdentity> {
    journal_artifacts
        .iter()
        .find(|artifact| artifact.relative_path_hex == relative_path)
        .and_then(|artifact| match &artifact.state {
            super::ArtifactState::Planned => None,
            super::ArtifactState::Created(evidence) | super::ArtifactState::Verified(evidence) => {
                super::parse_identity(&evidence.identity)
            }
        })
}

fn append_unexpected_children(
    directory: &File,
    directory_path: &Path,
    expected_identity: FileIdentity,
    parent_artifact_id: Option<u64>,
    expected_names: &std::collections::HashSet<std::ffi::OsString>,
    artifacts: &mut Vec<OperationArtifact>,
    next_artifact_id: &mut u64,
) -> bool {
    if handle_identity(directory) != Some(expected_identity)
        || crate::file_identity::path_identity(directory_path) != Some(expected_identity)
    {
        return true;
    }
    let Ok(entries) = fs::read_dir(directory_path) else {
        return true;
    };
    let mut unknown = false;
    for (index, entry) in entries.enumerate() {
        if index == MAX_DIRECT_INVENTORY_ENTRIES {
            unknown = true;
            break;
        }
        let Ok(entry) = entry else {
            unknown = true;
            continue;
        };
        let name = entry.file_name();
        if expected_names.contains(&name) {
            continue;
        }
        let path = directory_path.join(&name);
        append_uncertain_path_artifact(
            artifacts,
            *next_artifact_id,
            parent_artifact_id,
            &name,
            directory_path,
            expected_identity,
            path,
        );
        *next_artifact_id = next_artifact_id.saturating_add(1);
        unknown = true;
    }
    unknown
        || handle_identity(directory) != Some(expected_identity)
        || crate::file_identity::path_identity(directory_path) != Some(expected_identity)
}

fn append_uncertain_path_artifact(
    artifacts: &mut Vec<OperationArtifact>,
    artifact_id: u64,
    parent_artifact_id: Option<u64>,
    relative_name: &OsStr,
    parent_path: &Path,
    parent_identity: FileIdentity,
    path: std::path::PathBuf,
) -> (bool, Option<FileIdentity>, bool) {
    let parent_identity_matches =
        crate::file_identity::path_identity(parent_path).map(|current| current == parent_identity);
    let metadata = fs::symlink_metadata(&path).ok();
    let path_identity = crate::file_identity::path_identity(&path);
    let is_directory = metadata
        .as_ref()
        .is_some_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink());
    let retained = metadata.is_some();
    artifacts.push(OperationArtifact::from_split_inventory(
        SplitArtifactInventoryRecord {
            artifact_id,
            parent_artifact_id,
            relative_name: std::path::PathBuf::from(relative_name),
            parent_identity: Some(parent_identity),
            parent_identity_matches,
            role: OperationArtifactRole::UncertainEntry,
            path,
            identity: None,
            length: None,
            sha256: None,
            recorded_length: None,
            recorded_sha256: None,
            path_identity_matches: None,
            path_identity,
            path_length: metadata
                .as_ref()
                .filter(|metadata| metadata.file_type().is_file())
                .map(|metadata| metadata.len()),
            retained,
        },
    ));
    (retained, path_identity, is_directory)
}

fn collect_untrusted_direct_artifacts(
    plan: &SplitPlan<'_>,
    parent_path: &Path,
    journal_name: &OsStr,
) -> (Vec<OperationArtifact>, bool) {
    let snapshot = &plan.snapshot;
    let state = &plan.state;
    let mut artifacts = Vec::new();
    let parent_path_identity = crate::file_identity::path_identity(parent_path);
    let parent_identity_matches = handle_identity(&state.destination_parent)
        .zip(parent_path_identity)
        .map(|(handle, path)| {
            handle == state.destination_parent_identity && path == state.destination_parent_identity
        });
    append_uncertain_path_artifact(
        &mut artifacts,
        0,
        None,
        journal_name,
        parent_path,
        state.destination_parent_identity,
        parent_path.join(journal_name),
    );
    let Some(bundle_name) = snapshot.bundle_directory.file_name() else {
        return (artifacts, true);
    };
    let (bundle_retained, bundle_path_identity, bundle_is_directory) =
        append_uncertain_path_artifact(
            &mut artifacts,
            1,
            None,
            bundle_name,
            parent_path,
            state.destination_parent_identity,
            snapshot.bundle_directory.clone(),
        );
    let mut next_artifact_id = 2;
    if parent_identity_matches == Some(true)
        && bundle_retained
        && bundle_is_directory
        && let Ok(bundle) = open_directory_at(
            &state.destination_parent,
            bundle_name,
            &snapshot.bundle_directory,
        )
        && handle_identity(&bundle) == bundle_path_identity
    {
        let no_expected_children = std::collections::HashSet::new();
        append_unexpected_children(
            &bundle,
            &snapshot.bundle_directory,
            handle_identity(&bundle).unwrap_or(state.destination_parent_identity),
            Some(1),
            &no_expected_children,
            &mut artifacts,
            &mut next_artifact_id,
        );
        if let Some(canonical_name) = snapshot.canonical_directory.file_name()
            && let Some(canonical_artifact) = artifacts
                .iter()
                .find(|artifact| artifact.path() == snapshot.canonical_directory)
        {
            let canonical_id = canonical_artifact.artifact_id();
            let canonical_identity = canonical_artifact
                .path_device()
                .zip(canonical_artifact.path_inode())
                .map(|(device, inode)| FileIdentity::from_parts(device, inode));
            if let (Some(expected), Ok(canonical)) = (
                canonical_identity,
                open_directory_at(&bundle, canonical_name, &snapshot.canonical_directory),
            ) && handle_identity(&canonical) == Some(expected)
            {
                append_unexpected_children(
                    &canonical,
                    &snapshot.canonical_directory,
                    expected,
                    Some(canonical_id),
                    &no_expected_children,
                    &mut artifacts,
                    &mut next_artifact_id,
                );
            }
        }
    }
    (artifacts, true)
}

fn check_cancelled(session: &OperationSession) -> Result<(), OperationFailureCode> {
    if session.cancellation_requested()? {
        session.record_observed_cancellation();
        Err(OperationFailureCode::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
fn direct_transaction_names(destination_name: &OsStr) -> (String, std::ffi::OsString) {
    direct_transaction_names_for_attempt(destination_name, 0)
}

fn direct_transaction_names_for_attempt(
    destination_name: &OsStr,
    attempt: u64,
) -> (String, std::ffi::OsString) {
    let encoded = super::encode_os_name(destination_name);
    let suffix = Sha256Digest::digest(encoded.as_bytes()).to_hex();
    let transaction_id = if attempt == 0 {
        format!("direct-{suffix}")
    } else {
        format!("direct-{suffix}-{attempt}")
    };
    let journal_name = format!(".nscb-split-{transaction_id}.journal").into();
    (transaction_id, journal_name)
}

fn create_direct_journal(
    parent: &File,
    parent_path: &Path,
    name: &OsStr,
    mut record: super::JournalRecord,
    #[cfg(test)] test_failpoint: Option<super::SplitTestFailpoint>,
) -> Result<super::JournalWriter, DirectJournalCreationFailure> {
    let journal_parent =
        journal_parent_for_sync(parent, parent_path).map_err(|_| DirectJournalCreationFailure {
            code: OperationFailureCode::WriteFailed,
            retained: false,
        })?;
    let mut file = create_file_exclusive(parent, parent_path, name).map_err(|error| {
        DirectJournalCreationFailure {
            code: if error.kind() == io::ErrorKind::AlreadyExists {
                OperationFailureCode::DestinationConflict
            } else {
                OperationFailureCode::WriteFailed
            },
            retained: false,
        }
    })?;
    let metadata = file.metadata().map_err(|_| DirectJournalCreationFailure {
        code: OperationFailureCode::WriteFailed,
        retained: true,
    })?;
    // FAT may assign a new identity when the journal's first data cluster is allocated.
    // Sync an unbound Prepared record, then append a bound Prepared record before returning.
    record.journal_identity = None;
    record.journal_mode = Some(artifact_mode(&metadata));
    if !super::journal_record_is_valid(&record) {
        return Err(DirectJournalCreationFailure {
            code: OperationFailureCode::WriteFailed,
            retained: true,
        });
    }
    let mut encoded = serde_json::to_vec(&record).map_err(|_| DirectJournalCreationFailure {
        code: OperationFailureCode::WriteFailed,
        retained: true,
    })?;
    encoded.push(b'\n');
    if encoded.len() > super::MAX_SPLIT_JOURNAL_BYTES {
        return Err(DirectJournalCreationFailure {
            code: OperationFailureCode::ResourceLimitExceeded,
            retained: true,
        });
    }
    file.write_all(&encoded)
        .and_then(|()| {
            sync_direct_file(
                &file,
                #[cfg(test)]
                test_failpoint,
                #[cfg(test)]
                super::SplitTestFailpoint::DirectFailJournalFileSync,
            )
        })
        .and_then(|()| {
            sync_direct_directory(
                parent,
                parent_path,
                #[cfg(test)]
                test_failpoint,
                #[cfg(test)]
                super::SplitTestFailpoint::DirectFailJournalDirectorySync,
            )
        })
        .map_err(|_| DirectJournalCreationFailure {
            code: OperationFailureCode::WriteFailed,
            retained: true,
        })?;
    #[cfg(test)]
    direct_test_process_loss_checkpoint(test_failpoint, "unbound-journal-synced");
    #[cfg(test)]
    if test_failpoint == Some(super::SplitTestFailpoint::DirectInterruptionAfterUnboundJournalSync)
    {
        return Err(DirectJournalCreationFailure {
            code: OperationFailureCode::PublicationFailed,
            retained: true,
        });
    }
    let identity = match (
        handle_identity(&file),
        crate::file_identity::path_identity(&parent_path.join(name)),
    ) {
        (Some(descriptor), Some(path)) if descriptor == path => descriptor,
        _ => {
            return Err(DirectJournalCreationFailure {
                code: OperationFailureCode::UnsupportedCapability,
                retained: true,
            });
        }
    };
    record.journal_identity = Some(super::identity_string(identity));
    if !super::journal_record_is_valid(&record) {
        return Err(DirectJournalCreationFailure {
            code: OperationFailureCode::WriteFailed,
            retained: true,
        });
    }
    let mut journal = super::JournalWriter {
        file,
        parent: journal_parent,
        record,
        poisoned: false,
    };
    journal
        .append(super::JournalPhase::Prepared, |_| {})
        .map_err(|code| DirectJournalCreationFailure {
            code,
            retained: true,
        })?;
    Ok(journal)
}

fn planned_journal_artifact(
    relative_path_hex: Vec<String>,
    parent_identity: FileIdentity,
    kind: super::ArtifactKind,
) -> super::JournalArtifact {
    super::JournalArtifact {
        relative_path_hex,
        parent_identity: super::identity_string(parent_identity),
        kind,
        state: super::ArtifactState::Planned,
    }
}

fn append_planned_journal_artifacts(
    journal: &mut super::JournalWriter,
    artifacts: Vec<super::JournalArtifact>,
) -> Result<(), OperationFailureCode> {
    let phase = journal.record.phase;
    journal.append(phase, |record| record.artifacts.extend(artifacts))
}

fn record_created_journal_artifact(
    journal: &mut super::JournalWriter,
    relative_path: &[String],
    evidence: super::ArtifactEvidence,
) -> Result<(), OperationFailureCode> {
    let phase = journal.record.phase;
    journal.append(phase, |record| {
        let artifact = record
            .artifacts
            .iter_mut()
            .find(|artifact| artifact.relative_path_hex == relative_path)
            .expect("created artifact was planned before creation");
        artifact.state = super::ArtifactState::Created(evidence);
    })
}

fn record_verified_journal_artifact(
    journal: &mut super::JournalWriter,
    relative_path: &[String],
    evidence: super::ArtifactEvidence,
) -> Result<(), OperationFailureCode> {
    let phase = journal.record.phase;
    journal.append(phase, |record| {
        let artifact = record
            .artifacts
            .iter_mut()
            .find(|artifact| artifact.relative_path_hex == relative_path)
            .expect("verified artifact was planned before creation");
        artifact.state = super::ArtifactState::Verified(evidence);
    })
}

fn directory_artifact_evidence(identity: FileIdentity, file: &File) -> super::ArtifactEvidence {
    let metadata = file.metadata().expect("open directory has metadata");
    super::ArtifactEvidence {
        identity: super::identity_string(identity),
        mode: artifact_mode(&metadata),
        link_count: None,
        length: None,
        sha256: None,
        change_seconds: None,
        change_nanoseconds: None,
    }
}

fn regular_file_artifact_evidence(
    identity: FileIdentity,
    file: &File,
    length: u64,
    sha256: Sha256Digest,
) -> super::ArtifactEvidence {
    let metadata = file.metadata().expect("open file has metadata");
    super::ArtifactEvidence {
        identity: super::identity_string(identity),
        mode: artifact_mode(&metadata),
        link_count: link_count(file),
        length: Some(length),
        sha256: Some(sha256.to_hex()),
        change_seconds: Some(0),
        change_nanoseconds: Some(0),
    }
}

#[cfg(unix)]
fn artifact_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    metadata.mode() & 0o7777
}

#[cfg(windows)]
fn artifact_mode(_metadata: &fs::Metadata) -> u32 {
    0
}

fn planned_segment_name(
    snapshot: &super::SplitPlanSnapshot,
    index: usize,
) -> Result<String, OperationFailureCode> {
    if snapshot.layout == crate::split_manifest::SplitLayout::Canonical {
        Ok(format!("{index:02}"))
    } else {
        snapshot
            .segment_names
            .get(index)
            .cloned()
            .ok_or(OperationFailureCode::ValidationFailed)
    }
}

fn encode_manifest_for_plan(
    snapshot: &super::SplitPlanSnapshot,
    source_sha256: Sha256Digest,
    segments: &[SplitManifestSegment],
) -> Result<Vec<u8>, OperationFailureCode> {
    match snapshot.layout {
        crate::split_manifest::SplitLayout::Canonical => {
            encode_manifest(snapshot.source.size(), source_sha256, segments)
        }
        layout => encode_legacy_manifest(layout, snapshot.source.size(), source_sha256, segments),
    }
    .map_err(|_| OperationFailureCode::ValidationFailed)
}

fn verify_source(
    state: &mut super::SplitPlanState<'_>,
    cancellation: Option<&CancellationHandle>,
) -> Result<(), OperationFailureCode> {
    let before = state
        .source_file
        .metadata()
        .map_err(|_| OperationFailureCode::SourceUnavailable)?;
    if handle_identity(&state.source_file) != Some(state.source_identity)
        || crate::file_identity::file_snapshot(&before, handle_identity(&state.source_file))
            != state.source_snapshot
        || handle_identity(&state.source_parent) != Some(state.source_parent_identity)
        || crate::file_identity::path_identity(&state.source_parent_path)
            != Some(state.source_parent_identity)
        || crate::file_identity::path_identity(&state.source_parent_path.join(&state.source_name))
            != Some(state.source_identity)
    {
        return Err(OperationFailureCode::SourceChanged);
    }

    state
        .source_file
        .seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::SourceUnavailable)?;
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; super::SPLIT_IO_BUFFER_SIZE];
    loop {
        if cancellation.is_some_and(|handle| handle.is_cancelled()) {
            return Err(OperationFailureCode::Cancelled);
        }
        let count = state
            .source_file
            .read(&mut buffer)
            .map_err(|_| OperationFailureCode::SourceChanged)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        size = size
            .checked_add(count as u64)
            .ok_or(OperationFailureCode::SplitSourceSizeUnsupported)?;
    }
    let after = state
        .source_file
        .metadata()
        .map_err(|_| OperationFailureCode::SourceChanged)?;
    if size != state.source_snapshot.len
        || Sha256Digest::from_bytes(hasher.finalize().into()) != state.source_sha256
        || crate::file_identity::file_snapshot(&after, handle_identity(&state.source_file))
            != state.source_snapshot
        || crate::file_identity::path_identity(&state.source_parent_path.join(&state.source_name))
            != Some(state.source_identity)
    {
        return Err(OperationFailureCode::SourceChanged);
    }
    Ok(())
}

fn verify_existing_bundle(
    snapshot: &super::SplitPlanSnapshot,
    state: &mut super::SplitPlanState<'_>,
    cancellation: Option<&CancellationHandle>,
) -> Result<bool, OperationFailureCode> {
    verify_existing_bundle_with_receipt(snapshot, state, cancellation, None)
}

fn verify_existing_bundle_with_receipt(
    snapshot: &super::SplitPlanSnapshot,
    state: &mut super::SplitPlanState<'_>,
    cancellation: Option<&CancellationHandle>,
    validated_receipt: Option<&SplitTrustReceipt>,
) -> Result<bool, OperationFailureCode> {
    let bundle = match open_plan_directory(&snapshot.bundle_directory) {
        Ok(bundle) => bundle,
        Err(_) => return Ok(false),
    };
    let bundle_identity =
        handle_identity(&bundle).ok_or(OperationFailureCode::UnsupportedCapability)?;
    if state
        .destination_identity
        .is_some_and(|planned| planned != bundle_identity)
        || crate::file_identity::path_identity(&snapshot.bundle_directory) != Some(bundle_identity)
    {
        return Ok(false);
    }
    let parent_path = snapshot
        .bundle_directory
        .parent()
        .ok_or(OperationFailureCode::UnsafePath)?;
    let Some(mount) = state.fat32_mount_identity else {
        return Err(OperationFailureCode::UnsupportedCapability);
    };
    mount.verify_parent(&state.destination_parent, parent_path)?;
    mount.verify_child(&bundle, snapshot.bundle_directory.as_path())?;

    let canonical_name = snapshot
        .canonical_directory
        .file_name()
        .ok_or(OperationFailureCode::UnsafePath)?;
    let bundle_path = snapshot.bundle_directory.as_path();
    let canonical = match open_child_directory(&bundle, bundle_path, canonical_name) {
        Ok(canonical) => canonical,
        Err(_) => return Ok(false),
    };
    let canonical_path = snapshot.canonical_directory.as_path();
    mount.verify_child(&canonical, canonical_path)?;
    let manifest_name = snapshot
        .manifest_path
        .file_name()
        .ok_or(OperationFailureCode::UnsafePath)?;
    let manifest_bytes = match read_child_file(&bundle, bundle_path, manifest_name) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(false),
    };
    let manifest = match crate::split_manifest::parse_manifest(&manifest_bytes) {
        Ok(manifest) => manifest,
        Err(_) => return Ok(false),
    };
    if manifest.layout != snapshot.layout
        || manifest.source_size != snapshot.source.size()
        || manifest.source_sha256 != state.source_sha256
        || manifest
            .segments
            .iter()
            .map(|segment| segment.size)
            .collect::<Vec<_>>()
            != snapshot.segment_lengths
        || manifest
            .segments
            .iter()
            .enumerate()
            .any(|(index, segment)| {
                planned_segment_name(snapshot, index).as_deref() != Ok(segment.name.as_str())
            })
        || encode_manifest_for_plan(snapshot, state.source_sha256, &manifest.segments)?
            != manifest_bytes
    {
        return Ok(false);
    }
    verify_source(state, cancellation)?;
    verify_output_contents(
        snapshot,
        state.source_sha256,
        &bundle,
        bundle_path,
        &canonical,
        canonical_path,
        &manifest_bytes,
        &manifest.segments,
        cancellation,
        &OperationSession::new(),
        true,
        None,
        None,
    )?;
    let manifest_sha256 = Sha256Digest::digest(&manifest_bytes);
    let is_cancelled = || cancellation.is_some_and(|handle| handle.is_cancelled());
    let receipt = if let Some(receipt) = validated_receipt {
        Some(receipt.clone())
    } else {
        state
            .trust_store
            .lookup_for_planning(&manifest_sha256, &is_cancelled)
            .map_err(|_| {
                if is_cancelled() {
                    OperationFailureCode::Cancelled
                } else {
                    OperationFailureCode::SplitTrustUnavailable
                }
            })?
    };
    if !receipt.is_some_and(|receipt| {
        receipt_matches_source(
            &receipt,
            snapshot.source.size(),
            state.source_sha256,
            manifest_sha256,
        )
    }) {
        return Ok(false);
    }
    if is_cancelled() {
        return Err(OperationFailureCode::Cancelled);
    }

    // Receipt lookup can take time. Recheck the source and every published
    // artifact before allowing that receipt to qualify this destination.
    mount.verify_parent(&state.destination_parent, parent_path)?;
    mount.verify_child(&bundle, bundle_path)?;
    mount.verify_child(&canonical, canonical_path)?;
    verify_source(state, cancellation)?;
    verify_output_contents(
        snapshot,
        state.source_sha256,
        &bundle,
        bundle_path,
        &canonical,
        canonical_path,
        &manifest_bytes,
        &manifest.segments,
        cancellation,
        &OperationSession::new(),
        true,
        None,
        None,
    )?;
    mount.verify_parent(&state.destination_parent, parent_path)?;
    mount.verify_child(&bundle, bundle_path)?;
    mount.verify_child(&canonical, canonical_path)?;
    if is_cancelled() {
        return Err(OperationFailureCode::Cancelled);
    }
    Ok(true)
}

fn receipt_matches_source(
    receipt: &SplitTrustReceipt,
    source_size: u64,
    source_sha256: Sha256Digest,
    manifest_sha256: Sha256Digest,
) -> bool {
    !receipt.is_revoked()
        && receipt.source_size_bytes() == source_size
        && *receipt.source_sha256() == source_sha256
        && *receipt.manifest_sha256() == manifest_sha256
}

fn receipt_predecessor_state(
    receipt: Option<&SplitTrustReceipt>,
    source_size: u64,
    source_sha256: Sha256Digest,
    manifest_sha256: Sha256Digest,
) -> super::JournalReceiptPredecessorState {
    match receipt {
        None => super::JournalReceiptPredecessorState::Absent,
        Some(receipt) if receipt.is_revoked() => super::JournalReceiptPredecessorState::Revoked,
        Some(receipt)
            if receipt_matches_source(receipt, source_size, source_sha256, manifest_sha256) =>
        {
            super::JournalReceiptPredecessorState::Active
        }
        Some(_) => super::JournalReceiptPredecessorState::Mismatched,
    }
}

fn observed_receipt_state(
    receipt: Option<&SplitTrustReceipt>,
    source_size: u64,
    source_sha256: Sha256Digest,
    manifest_sha256: Sha256Digest,
) -> super::JournalReceiptObservedState {
    match receipt {
        None => super::JournalReceiptObservedState::Absent,
        Some(receipt) if receipt.is_revoked() => super::JournalReceiptObservedState::Revoked,
        Some(receipt)
            if receipt_matches_source(receipt, source_size, source_sha256, manifest_sha256) =>
        {
            super::JournalReceiptObservedState::Active
        }
        Some(_) => super::JournalReceiptObservedState::Mismatched,
    }
}

fn initial_receipt_evidence(
    receipt: Option<&SplitTrustReceipt>,
    source_size: u64,
    source_sha256: Sha256Digest,
    manifest_sha256: Sha256Digest,
) -> super::JournalReceiptEvidence {
    super::JournalReceiptEvidence {
        predecessor_revision: receipt.map_or(0, SplitTrustReceipt::predecessor_revision),
        predecessor_state: receipt_predecessor_state(
            receipt,
            source_size,
            source_sha256,
            manifest_sha256,
        ),
        admission: super::JournalReceiptAdmission::NotAdmitted,
        issue_result: super::JournalReceiptIssueResult::NotAttempted,
        observed_state: observed_receipt_state(
            receipt,
            source_size,
            source_sha256,
            manifest_sha256,
        ),
        observed_revision: receipt.map(SplitTrustReceipt::predecessor_revision),
        confirmation: super::JournalReceiptConfirmation::PredecessorObserved,
    }
}

fn journal_archive_status(
    status: crate::split_finalization::SplitArchiveAttributeStatus,
) -> super::JournalArchiveStatus {
    use crate::split_finalization::SplitArchiveAttributeStatus as Status;
    match status {
        Status::Set => super::JournalArchiveStatus::Set,
        Status::AlreadySet => super::JournalArchiveStatus::AlreadySet,
        Status::ExternalFinalizationRequired => {
            super::JournalArchiveStatus::ExternalFinalizationRequired
        }
        Status::UnsupportedFilesystem => super::JournalArchiveStatus::UnsupportedFilesystem,
        Status::UnqualifiedPlatform => super::JournalArchiveStatus::UnqualifiedPlatform,
        Status::AttributeReadFailed
        | Status::AttributeSetFailed
        | Status::AttributeReadbackFailed => {
            unreachable!("attribute failures are stored as journal failures")
        }
    }
}

fn journal_archive_failure(
    code: crate::split_finalization::SplitFinalizationErrorCode,
) -> super::JournalArchiveFailure {
    use crate::split_finalization::SplitFinalizationErrorCode as Code;
    match code {
        Code::InvalidSplitSet => super::JournalArchiveFailure::InvalidSplitSet,
        Code::DestinationChanged => super::JournalArchiveFailure::DestinationChanged,
        Code::AttributeReadFailed => super::JournalArchiveFailure::AttributeReadFailed,
        Code::AttributeSetFailed => super::JournalArchiveFailure::AttributeSetFailed,
        Code::AttributeReadbackFailed => super::JournalArchiveFailure::AttributeReadbackFailed,
    }
}

fn archive_attribute_failure_is_non_integrity(
    code: crate::split_finalization::SplitFinalizationErrorCode,
    manifest_consistency_verified: bool,
) -> bool {
    manifest_consistency_verified
        && matches!(
            code,
            crate::split_finalization::SplitFinalizationErrorCode::AttributeReadFailed
                | crate::split_finalization::SplitFinalizationErrorCode::AttributeSetFailed
                | crate::split_finalization::SplitFinalizationErrorCode::AttributeReadbackFailed
        )
}

fn archive_failure_code(
    code: crate::split_finalization::SplitFinalizationErrorCode,
) -> OperationFailureCode {
    match code {
        crate::split_finalization::SplitFinalizationErrorCode::DestinationChanged => {
            OperationFailureCode::DestinationChanged
        }
        _ => OperationFailureCode::ValidationFailed,
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_output_contents(
    snapshot: &super::SplitPlanSnapshot,
    source_sha256: Sha256Digest,
    bundle: &File,
    bundle_path: &Path,
    canonical: &File,
    canonical_path: &Path,
    expected_manifest: &[u8],
    segments: &[SplitManifestSegment],
    cancellation: Option<&CancellationHandle>,
    session: &OperationSession,
    manifest_installed: bool,
    segment_writers: Option<&[File]>,
    manifest_writer: Option<&File>,
) -> Result<(), OperationFailureCode> {
    if segment_writers.is_some_and(|writers| writers.len() != segments.len())
        || manifest_writer.is_some() && !manifest_installed
    {
        return Err(OperationFailureCode::ValidationFailed);
    }
    let bundle_identity =
        handle_identity(bundle).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let canonical_identity =
        handle_identity(canonical).ok_or(OperationFailureCode::UnsupportedCapability)?;
    if crate::file_identity::path_identity(bundle_path) != Some(bundle_identity)
        || crate::file_identity::path_identity(canonical_path) != Some(canonical_identity)
    {
        return Err(OperationFailureCode::DestinationChanged);
    }
    let canonical_name = snapshot
        .canonical_directory
        .file_name()
        .ok_or(OperationFailureCode::UnsafePath)?;
    let manifest_name = snapshot
        .manifest_path
        .file_name()
        .ok_or(OperationFailureCode::UnsafePath)?;
    let outer_names = if manifest_installed {
        vec![canonical_name, manifest_name]
    } else {
        vec![canonical_name]
    };
    if !directory_has_exact_entries(bundle_path, &outer_names) {
        return Err(OperationFailureCode::ValidationFailed);
    }
    let names = segments
        .iter()
        .map(|segment| OsStr::new(&segment.name).to_os_string())
        .collect::<Vec<_>>();
    if !directory_has_names(canonical_path, &names) {
        return Err(OperationFailureCode::ValidationFailed);
    }
    for (index, segment) in segments.iter().enumerate() {
        if session.cancellation_requested().unwrap_or(true)
            || cancellation.is_some_and(|handle| handle.is_cancelled())
        {
            return Err(OperationFailureCode::Cancelled);
        }
        let mut file = open_file_child(canonical, canonical_path, OsStr::new(&segment.name))
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        let path = canonical_path.join(&segment.name);
        if let Some(writer) = segment_writers.and_then(|writers| writers.get(index)) {
            verify_bound_file(writer, &file, &path)?;
        }
        let before = file
            .metadata()
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        if before.len() != segment.size
            || !before.file_type().is_file()
            || link_count(&file) != Some(1)
        {
            return Err(OperationFailureCode::ValidationFailed);
        }
        let (size, digest) = hash_file(&mut file, cancellation)?;
        let after = file
            .metadata()
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        if size != segment.size
            || digest != segment.sha256
            || crate::file_identity::file_snapshot(&before, handle_identity(&file))
                != crate::file_identity::file_snapshot(&after, handle_identity(&file))
            || crate::file_identity::path_identity(&path) != handle_identity(&file)
        {
            return Err(OperationFailureCode::ValidationFailed);
        }
        if let Some(writer) = segment_writers.and_then(|writers| writers.get(index)) {
            verify_bound_file(writer, &file, &path)?;
        }
    }
    if manifest_installed {
        let mut file = open_file_child(bundle, bundle_path, manifest_name)
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        let path = bundle_path.join(manifest_name);
        if let Some(writer) = manifest_writer {
            verify_bound_file(writer, &file, &path)?;
        }
        let before = file
            .metadata()
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        if !before.file_type().is_file() || link_count(&file) != Some(1) {
            return Err(OperationFailureCode::ValidationFailed);
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        let after = file
            .metadata()
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        if crate::file_identity::file_snapshot(&before, handle_identity(&file))
            != crate::file_identity::file_snapshot(&after, handle_identity(&file))
            || crate::file_identity::path_identity(&path) != handle_identity(&file)
        {
            return Err(OperationFailureCode::ValidationFailed);
        }
        if let Some(writer) = manifest_writer {
            verify_bound_file(writer, &file, &path)?;
        }
        if bytes != expected_manifest {
            return Err(OperationFailureCode::ValidationFailed);
        }
        let manifest = crate::split_manifest::parse_manifest(&bytes)
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        if manifest.layout != snapshot.layout
            || manifest.source_size != snapshot.source.size()
            || manifest.source_sha256 != source_sha256
            || encode_manifest_for_plan(snapshot, source_sha256, segments)? != bytes
        {
            return Err(OperationFailureCode::ValidationFailed);
        }
    } else if crate::file_identity::path_identity(&snapshot.manifest_path).is_some() {
        return Err(OperationFailureCode::DestinationConflict);
    }
    Ok(())
}

fn verify_bound_file(
    writer: &File,
    reader: &File,
    path: &Path,
) -> Result<(), OperationFailureCode> {
    let writer_identity =
        handle_identity(writer).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let reader_identity =
        handle_identity(reader).ok_or(OperationFailureCode::UnsupportedCapability)?;
    if writer_identity != reader_identity
        || crate::file_identity::path_identity(path) != Some(writer_identity)
    {
        return Err(OperationFailureCode::DestinationChanged);
    }
    Ok(())
}

fn directory_has_exact_entries(path: &Path, names: &[&OsStr]) -> bool {
    directory_has_names(
        path,
        &names
            .iter()
            .map(|name| name.to_os_string())
            .collect::<Vec<_>>(),
    )
}

fn directory_has_names(path: &Path, names: &[std::ffi::OsString]) -> bool {
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    let mut observed = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        let Ok(kind) = entry.file_type() else {
            return false;
        };
        if kind.is_symlink() || !(kind.is_dir() || kind.is_file()) {
            return false;
        }
        observed.push(entry.file_name());
    }
    observed.len() == names.len()
        && names
            .iter()
            .all(|name| observed.iter().any(|item| item == name))
}

fn read_child_file(parent: &File, parent_path: &Path, name: &OsStr) -> io::Result<Vec<u8>> {
    let mut file = open_file_child(parent, parent_path, name)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() || metadata.len() > super::MAX_SPLIT_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid manifest file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    (&mut file)
        .take(super::MAX_SPLIT_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > super::MAX_SPLIT_MANIFEST_BYTES
        || handle_identity(&file) != crate::file_identity::path_identity(&parent_path.join(name))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "manifest changed",
        ));
    }
    Ok(bytes)
}

fn hash_file(
    file: &mut File,
    cancellation: Option<&CancellationHandle>,
) -> Result<(u64, Sha256Digest), OperationFailureCode> {
    file.seek(SeekFrom::Start(0))
        .map_err(|_| OperationFailureCode::ValidationFailed)?;
    let mut hasher = Sha256::new();
    let mut length = 0_u64;
    let mut buffer = [0_u8; super::SPLIT_IO_BUFFER_SIZE];
    loop {
        if cancellation.is_some_and(|handle| handle.is_cancelled()) {
            return Err(OperationFailureCode::Cancelled);
        }
        let count = file
            .read(&mut buffer)
            .map_err(|_| OperationFailureCode::ValidationFailed)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        length = length
            .checked_add(count as u64)
            .ok_or(OperationFailureCode::ValidationFailed)?;
    }
    Ok((length, Sha256Digest::from_bytes(hasher.finalize().into())))
}

#[cfg(unix)]
fn link_count(file: &File) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().ok().map(|metadata| metadata.nlink())
}

#[cfg(windows)]
fn link_count(file: &File) -> Option<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    // SAFETY: `BY_HANDLE_FILE_INFORMATION` accepts a zero-initialized output buffer.
    let mut information = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
    // SAFETY: `file` owns a valid handle for the duration of the native call.
    let succeeded =
        unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut information) };
    (succeeded != 0).then_some(u64::from(information.nNumberOfLinks))
}

#[cfg(not(any(unix, windows)))]
fn link_count(_file: &File) -> Option<u64> {
    None
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Fat32MountIdentity {
    directory: FileIdentity,
    filesystem_identity: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MountedFilesystem {
    Fat32(Fat32MountIdentity),
    Other,
}

impl Fat32MountIdentity {
    pub(super) fn verify_parent(
        self,
        directory: &File,
        directory_path: &Path,
    ) -> Result<(), OperationFailureCode> {
        if handle_identity(directory) != Some(self.directory) {
            return Err(OperationFailureCode::DestinationChanged);
        }
        let current = open_plan_directory(directory_path)
            .map_err(|_| OperationFailureCode::DestinationChanged)?;
        #[cfg(test)]
        {
            if handle_identity(&current) == Some(self.directory)
                && crate::file_identity::path_identity(directory_path) == Some(self.directory)
            {
                Ok(())
            } else {
                Err(OperationFailureCode::DestinationChanged)
            }
        }
        #[cfg(not(test))]
        match identify_mounted_filesystem(&current)? {
            MountedFilesystem::Fat32(current_identity)
                if current_identity == self
                    && handle_identity(directory) == Some(self.directory) =>
            {
                Ok(())
            }
            _ => Err(OperationFailureCode::DestinationChanged),
        }
    }

    /// Confirms a held child directory still matches its visible path and filesystem identity.
    pub(super) fn verify_child(
        self,
        directory: &File,
        directory_path: &Path,
    ) -> Result<(), OperationFailureCode> {
        let held_identity =
            handle_identity(directory).ok_or(OperationFailureCode::DestinationChanged)?;
        let current = open_plan_directory(directory_path)
            .map_err(|_| OperationFailureCode::DestinationChanged)?;
        if handle_identity(&current) != Some(held_identity) {
            return Err(OperationFailureCode::DestinationChanged);
        }
        #[cfg(test)]
        {
            if held_identity.device() == self.filesystem_identity {
                Ok(())
            } else {
                Err(OperationFailureCode::DestinationChanged)
            }
        }
        #[cfg(not(test))]
        match identify_mounted_filesystem(&current)? {
            MountedFilesystem::Fat32(current_identity)
                if current_identity.filesystem_identity == self.filesystem_identity =>
            {
                Ok(())
            }
            _ => Err(OperationFailureCode::DestinationChanged),
        }
    }
}

pub(super) fn open_plan_directory(path: &Path) -> io::Result<File> {
    #[cfg(target_os = "macos")]
    {
        super::open_directory(path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let directory = crate::file_identity::open_directory_handle(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "directory open failed"))?;
        if !directory.metadata()?.is_dir()
            || handle_identity(&directory) != crate::file_identity::path_identity(path)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory identity changed",
            ));
        }
        Ok(directory)
    }
}

pub(super) fn open_source_for_plan(
    parent: &File,
    _parent_path: &Path,
    name: &OsStr,
) -> io::Result<File> {
    #[cfg(target_os = "macos")]
    {
        super::open_file_at(parent, name)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let path = _parent_path.join(name);
        let name_c = c_name(name)?;
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(descriptor) };
        if !file.metadata()?.file_type().is_file()
            || handle_identity(parent) != crate::file_identity::path_identity(_parent_path)
            || handle_identity(&file) != crate::file_identity::path_identity(&path)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source identity changed",
            ));
        }
        Ok(file)
    }
    #[cfg(all(not(target_os = "macos"), not(unix)))]
    {
        if handle_identity(parent) != crate::file_identity::path_identity(_parent_path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source parent identity changed",
            ));
        }
        let path = _parent_path.join(name);
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000);
        }
        let file = options.open(&path)?;
        if !file.metadata()?.file_type().is_file()
            || handle_identity(parent) != crate::file_identity::path_identity(_parent_path)
            || handle_identity(&file) != crate::file_identity::path_identity(&path)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source identity changed",
            ));
        }
        Ok(file)
    }
}

pub(super) fn open_optional_directory(
    parent: &File,
    parent_path: &Path,
    name: &OsStr,
) -> Result<Option<File>, OperationError> {
    if handle_identity(parent) != crate::file_identity::path_identity(parent_path) {
        return Err(OperationError::new(
            OperationFailureCode::DestinationChanged,
        ));
    }
    let path = parent_path.join(name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(OperationError::new(
            OperationFailureCode::DestinationUnavailable,
        )),
        Ok(metadata) if !metadata.file_type().is_dir() => Err(OperationError::new(
            OperationFailureCode::DestinationConflict,
        )),
        Ok(_) => {
            let directory = open_plan_directory(&path)
                .map_err(|_| OperationError::new(OperationFailureCode::DestinationChanged))?;
            if handle_identity(&directory) != crate::file_identity::path_identity(&path) {
                return Err(OperationError::new(
                    OperationFailureCode::DestinationChanged,
                ));
            }
            Ok(Some(directory))
        }
    }
}

pub(super) fn open_child_directory(
    parent: &File,
    parent_path: &Path,
    name: &OsStr,
) -> io::Result<File> {
    verify_parent_path(parent, parent_path)?;
    let path = parent_path.join(name);
    let directory = open_directory_at(parent, name, &path)?;
    if !directory.metadata()?.is_dir()
        || handle_identity(&directory) != crate::file_identity::path_identity(&path)
        || handle_identity(parent) != crate::file_identity::path_identity(parent_path)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory identity changed",
        ));
    }
    Ok(directory)
}

pub(super) fn create_directory_exclusive(
    parent: &File,
    parent_path: &Path,
    name: &OsStr,
) -> io::Result<File> {
    verify_parent_path(parent, parent_path)?;
    let path = parent_path.join(name);
    #[cfg(unix)]
    let directory = {
        let name_c = c_name(name)?;
        // SAFETY: the parent descriptor is live and name is a single path component.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name_c.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        open_child_directory(parent, parent_path, name)?
    };
    #[cfg(windows)]
    let directory = {
        let create_parent = windows_relative::open_parent_for_create(parent, parent_path)?;
        windows_relative::open_child(&create_parent, name, true, true, false)?
    };
    if handle_identity(&directory) != crate::file_identity::path_identity(&path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "created directory identity changed",
        ));
    }
    Ok(directory)
}

pub(super) fn create_file_exclusive(
    parent: &File,
    parent_path: &Path,
    name: &OsStr,
) -> io::Result<File> {
    verify_parent_path(parent, parent_path)?;
    let path = parent_path.join(name);
    #[cfg(unix)]
    let file = {
        let name_c = c_name(name)?;
        // SAFETY: the parent descriptor is live and name is a single path component.
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0o600,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new owned file descriptor.
        unsafe { File::from_raw_fd(descriptor) }
    };
    #[cfg(windows)]
    let file = {
        let create_parent = windows_relative::open_parent_for_create(parent, parent_path)?;
        windows_relative::open_child(&create_parent, name, false, true, true)?
    };
    if !file.metadata()?.file_type().is_file()
        || handle_identity(&file) != crate::file_identity::path_identity(&path)
        || handle_identity(parent) != crate::file_identity::path_identity(parent_path)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "created file identity changed",
        ));
    }
    Ok(file)
}

pub(super) fn open_file_child(parent: &File, parent_path: &Path, name: &OsStr) -> io::Result<File> {
    verify_parent_path(parent, parent_path)?;
    let path = parent_path.join(name);
    #[cfg(unix)]
    let file = {
        let name_c = c_name(name)?;
        // SAFETY: the parent descriptor is live and name is a single path component.
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new owned file descriptor.
        unsafe { File::from_raw_fd(descriptor) }
    };
    #[cfg(windows)]
    let file = { windows_relative::open_child(parent, name, false, false, false)? };
    if !file.metadata()?.file_type().is_file()
        || handle_identity(&file) != crate::file_identity::path_identity(&path)
        || handle_identity(parent) != crate::file_identity::path_identity(parent_path)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file identity changed",
        ));
    }
    Ok(file)
}

fn open_direct_journal_writer(
    parent: &File,
    parent_path: &Path,
    name: &OsStr,
) -> io::Result<super::JournalWriter> {
    let journal_parent = journal_parent_for_sync(parent, parent_path)?;
    let file = open_writable_file_child(parent, parent_path, name)?;
    super::build_journal_writer(&journal_parent, name, file)
}

/// Reopens a journal parent with write access for synchronization.
///
/// Windows rejects `FlushFileBuffers` on the read-only handle used for path
/// identity. This helper opens the same directory for writing, then verifies
/// that the handle and current path still match the original identity.
fn journal_parent_for_sync(parent: &File, parent_path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        windows_relative::open_directory_for_sync(parent, parent_path)
    }
    #[cfg(not(windows))]
    {
        let _ = parent_path;
        parent.try_clone()
    }
}

fn open_writable_file_child(parent: &File, parent_path: &Path, name: &OsStr) -> io::Result<File> {
    if !name.to_str().is_some_and(super::is_safe_component_name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid journal basename",
        ));
    }
    verify_parent_path(parent, parent_path)?;
    let path = parent_path.join(name);
    #[cfg(unix)]
    let file = {
        let name_c = c_name(name)?;
        // SAFETY: the parent descriptor is live and name is one validated component.
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDWR | libc::O_APPEND | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new owned file descriptor.
        unsafe { File::from_raw_fd(descriptor) }
    };
    #[cfg(windows)]
    let file = windows_relative::open_child(parent, name, false, false, true)?;
    if !file.metadata()?.file_type().is_file()
        || handle_identity(&file) != crate::file_identity::path_identity(&path)
        || handle_identity(parent) != crate::file_identity::path_identity(parent_path)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "journal identity changed",
        ));
    }
    Ok(file)
}

fn verify_parent_path(parent: &File, parent_path: &Path) -> io::Result<()> {
    if handle_identity(parent) != crate::file_identity::path_identity(parent_path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "parent identity changed",
        ));
    }
    Ok(())
}

fn sync_directory(directory: &File, path: &Path) -> io::Result<()> {
    let identity = handle_identity(directory).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "directory identity unavailable")
    })?;
    if crate::file_identity::path_identity(path) != Some(identity) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory identity changed before synchronization",
        ));
    }
    #[cfg(unix)]
    directory.sync_all()?;
    #[cfg(windows)]
    windows_relative::open_directory_for_sync(directory, path)?.sync_all()?;
    if handle_identity(directory) != Some(identity)
        || crate::file_identity::path_identity(path) != Some(identity)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory identity changed after synchronization",
        ));
    }
    Ok(())
}

/// Syncs a file written by direct publication.
/// Tests can inject an I/O error at this call boundary.
fn sync_direct_file(
    file: &File,
    #[cfg(test)] failpoint: Option<super::SplitTestFailpoint>,
    #[cfg(test)] injected_failure: super::SplitTestFailpoint,
) -> io::Result<()> {
    #[cfg(test)]
    if failpoint == Some(injected_failure) {
        return Err(io::Error::other(
            "injected direct publication file sync error",
        ));
    }
    file.sync_all()
}

fn direct_write_failure(error: &io::Error) -> OperationFailureCode {
    if error.kind() == io::ErrorKind::StorageFull {
        OperationFailureCode::InsufficientStorage
    } else {
        OperationFailureCode::WriteFailed
    }
}

fn write_direct_segment_chunk(
    file: &mut File,
    bytes: &[u8],
    #[cfg(test)] failpoint: Option<super::SplitTestFailpoint>,
) -> io::Result<()> {
    #[cfg(test)]
    if let Some((max_chunk, fail_after)) = match failpoint {
        Some(super::SplitTestFailpoint::DirectShortWrite) => Some((7, None)),
        Some(super::SplitTestFailpoint::DirectFailSegmentCapacity) => Some((7, Some(31))),
        _ => None,
    } {
        let mut writer = DirectTestShortWriter {
            file,
            max_chunk,
            fail_after,
            bytes_written: 0,
        };
        return writer.write_all(bytes);
    }
    file.write_all(bytes)
}

#[cfg(test)]
struct DirectTestShortWriter<'a> {
    file: &'a mut File,
    max_chunk: usize,
    fail_after: Option<usize>,
    bytes_written: usize,
}

#[cfg(test)]
impl Write for DirectTestShortWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .fail_after
            .is_some_and(|limit| self.bytes_written >= limit)
        {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected destination capacity exhaustion",
            ));
        }
        let mut count = bytes.len().min(self.max_chunk);
        if let Some(limit) = self.fail_after {
            count = count.min(limit.saturating_sub(self.bytes_written));
        }
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected destination capacity exhaustion",
            ));
        }
        let written = self.file.write(&bytes[..count])?;
        self.bytes_written += written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Syncs a direct-publication directory and rechecks its identity.
/// Tests can inject an I/O error at this sync boundary.
fn sync_direct_directory(
    directory: &File,
    path: &Path,
    #[cfg(test)] failpoint: Option<super::SplitTestFailpoint>,
    #[cfg(test)] injected_failure: super::SplitTestFailpoint,
) -> io::Result<()> {
    #[cfg(test)]
    if failpoint == Some(injected_failure)
        || (injected_failure == super::SplitTestFailpoint::DirectFailFinalizationDirectorySync
            && failpoint
                == Some(
                    super::SplitTestFailpoint::DirectFailArchiveAttributeReadAndFinalizationDirectorySync,
                ))
    {
        return Err(io::Error::other(
            "injected direct publication directory sync error",
        ));
    }
    sync_directory(directory, path)
}

#[cfg(unix)]
fn open_directory_at(parent: &File, name: &OsStr, path: &Path) -> io::Result<File> {
    let name_c = c_name(name)?;
    // SAFETY: the parent descriptor is live and name is a single path component.
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned file descriptor.
    let directory = unsafe { File::from_raw_fd(descriptor) };
    if !directory.metadata()?.is_dir()
        || handle_identity(&directory) != crate::file_identity::path_identity(path)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory identity changed",
        ));
    }
    Ok(directory)
}

#[cfg(windows)]
fn open_directory_at(parent: &File, name: &OsStr, path: &Path) -> io::Result<File> {
    let directory = windows_relative::open_child(parent, name, true, false, false)?;
    if !directory.metadata()?.is_dir()
        || handle_identity(&directory) != crate::file_identity::path_identity(path)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory identity changed",
        ));
    }
    Ok(directory)
}

#[cfg(unix)]
fn c_name(name: &OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

#[cfg(any(target_os = "linux", test))]
fn classify_linux_fat32(f_type: i64, block_size: u64, blocks: u64) -> LinuxFat32Evidence {
    if f_type != MSDOS_SUPER_MAGIC
        || !(MIN_FAT_CLUSTER_SIZE..=MAX_FAT_CLUSTER_SIZE).contains(&block_size)
        || !block_size.is_power_of_two()
    {
        return LinuxFat32Evidence::Unsupported;
    }
    if blocks <= FAT16_MAX_CLUSTERS {
        return LinuxFat32Evidence::AmbiguousClusterCount;
    }
    LinuxFat32Evidence::Supported
}

pub(super) fn identify_mounted_filesystem(
    directory: &File,
) -> Result<MountedFilesystem, OperationFailureCode> {
    #[cfg(target_os = "macos")]
    {
        identify_macos(directory)
    }
    #[cfg(target_os = "linux")]
    {
        identify_linux(directory)
    }
    #[cfg(windows)]
    {
        identify_windows(directory)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = directory;
        Err(OperationFailureCode::UnsupportedCapability)
    }
}

#[cfg(target_os = "macos")]
fn identify_macos(directory: &File) -> Result<MountedFilesystem, OperationFailureCode> {
    use std::os::fd::AsRawFd;

    // f_fssubtype uses the FAT volume subtype reported by the mounted filesystem.
    const FAT32_SUBTYPE: u32 = 2;
    let mut status = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the directory descriptor remains open and status points to the
    // complete statfs output structure.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), status.as_mut_ptr()) } != 0 {
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    // SAFETY: fstatfs returned success and initialized the complete structure.
    let status = unsafe { status.assume_init() };
    let filesystem_name = status
        .f_fstypename
        .iter()
        .map(|byte| *byte as u8)
        .take_while(|byte| *byte != 0)
        .collect::<Vec<_>>();
    if filesystem_name != b"msdos" {
        return Ok(MountedFilesystem::Other);
    }
    if status.f_fssubtype != FAT32_SUBTYPE
        || status.f_bsize == 0
        || status.f_blocks == 0
        || status.f_flags & libc::MNT_LOCAL as u32 == 0
        || status.f_flags & libc::MNT_RDONLY as u32 != 0
    {
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    let identity = handle_identity(directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let volume = identity.device();
    Ok(MountedFilesystem::Fat32(Fat32MountIdentity {
        directory: identity,
        filesystem_identity: volume,
    }))
}

#[cfg(target_os = "linux")]
fn identify_linux(directory: &File) -> Result<MountedFilesystem, OperationFailureCode> {
    use std::os::fd::AsRawFd;

    const STATX_MNT_ID_UNIQUE: libc::c_uint = 0x0000_4000;
    const AT_EMPTY_PATH: libc::c_int = 0x1000;

    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the directory descriptor remains open and filesystem points to
    // the complete statfs output structure.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    // SAFETY: fstatfs returned success and initialized the complete structure.
    let filesystem = unsafe { filesystem.assume_init() };
    // `c_long` is narrower than `i64` on 32-bit Linux targets.
    #[allow(clippy::unnecessary_cast)]
    let f_type = filesystem.f_type as i64;
    if f_type != MSDOS_SUPER_MAGIC {
        return Ok(MountedFilesystem::Other);
    }
    let block_size = u64::try_from(filesystem.f_bsize).unwrap_or(0);
    // `c_ulong` is narrower than `u64` on 32-bit Linux targets.
    #[allow(clippy::useless_conversion)]
    let blocks = u64::try_from(filesystem.f_blocks).unwrap_or(0);
    match classify_linux_fat32(f_type, block_size, blocks) {
        LinuxFat32Evidence::Supported => {}
        LinuxFat32Evidence::AmbiguousClusterCount | LinuxFat32Evidence::Unsupported => {
            return Err(OperationFailureCode::UnsupportedCapability);
        }
    }

    let empty_path = b"\0";
    let mut extended = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: directory is a live descriptor. AT_EMPTY_PATH binds statx to that
    // descriptor, and extended is a valid statx output buffer.
    if unsafe {
        libc::statx(
            directory.as_raw_fd(),
            empty_path.as_ptr().cast(),
            AT_EMPTY_PATH,
            STATX_MNT_ID_UNIQUE,
            extended.as_mut_ptr(),
        )
    } != 0
    {
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    // SAFETY: statx returned success and initialized the complete structure.
    let extended = unsafe { extended.assume_init() };
    if extended.stx_mask & STATX_MNT_ID_UNIQUE == 0 {
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    let identity = handle_identity(directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    Ok(MountedFilesystem::Fat32(Fat32MountIdentity {
        directory: identity,
        filesystem_identity: extended.stx_mnt_id,
    }))
}

#[cfg(windows)]
fn identify_windows(directory: &File) -> Result<MountedFilesystem, OperationFailureCode> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;

    let mut volume_name = [0_u16; 64];
    let mut filesystem_name = [0_u16; 32];
    let mut serial = 0_u32;
    let mut maximum_component_length = 0_u32;
    let mut filesystem_flags = 0_u32;
    // SAFETY: the open directory handle remains valid for the call, and each
    // output buffer has the size supplied to the API.
    let succeeded = unsafe {
        GetVolumeInformationByHandleW(
            AsRawHandle::as_raw_handle(directory).cast(),
            volume_name.as_mut_ptr(),
            volume_name.len() as u32,
            &mut serial,
            &mut maximum_component_length,
            &mut filesystem_flags,
            filesystem_name.as_mut_ptr(),
            filesystem_name.len() as u32,
        )
    };
    if succeeded == 0 {
        return Err(OperationFailureCode::UnsupportedCapability);
    }
    let name_length = filesystem_name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(filesystem_name.len());
    let name = String::from_utf16_lossy(&filesystem_name[..name_length]);
    if !name.eq_ignore_ascii_case("FAT32") {
        return Ok(MountedFilesystem::Other);
    }
    let identity = handle_identity(directory).ok_or(OperationFailureCode::UnsupportedCapability)?;
    let _ = (volume_name, maximum_component_length, filesystem_flags);
    Ok(MountedFilesystem::Fat32(Fat32MountIdentity {
        directory: identity,
        filesystem_identity: u64::from(serial),
    }))
}

#[cfg(test)]
mod tests {
    use super::super::SplitTestFailpoint;
    use super::{
        DirectFailure, Fat32MountIdentity, LinuxFat32Evidence, acquire_direct_destination_lock,
        classify_linux_fat32, direct_failure_result,
    };
    use crate::file_identity::{FileIdentity, file_snapshot, handle_identity};
    use crate::operation::{
        ConflictPolicy, OperationFailureCode, OperationMilestone, OperationOutcome,
        OperationResult, OperationSession, PlannedSource, SplitArtifactInventoryRecord,
        SplitPublicationState, SplitReceiptAttribution,
    };
    use crate::split_operation::{
        SplitBundleBaseline, SplitOutputPaths, SplitPlan, SplitPlanSnapshot, SplitPlanState,
        SplitPublicationKind, SplitReceiptCommitState,
    };
    use crate::split_trust::{
        LocalSplitTrustStore, SplitTrustCommitAction, SplitTrustReceipt, SplitTrustStore,
        SplitTrustStoreError, SplitTrustWriter,
    };
    use std::ffi::OsStr;
    use std::fs;
    #[cfg(windows)]
    use std::fs::File;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[cfg(windows)]
    #[test]
    fn direct_journal_syncs_the_identity_bound_prepared_record() {
        let root = tempfile::tempdir().unwrap();
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let plan = direct_test_plan(root.path(), b"journal sync", &trust);
        let bundle_name = plan.state.destination_name.as_os_str();
        let (transaction_id, journal_name) = super::direct_transaction_names(bundle_name);
        let mut record = super::super::JournalRecord::new_direct_fat32(
            transaction_id,
            &plan.snapshot,
            &plan.state,
        );
        record.artifacts.push(super::planned_journal_artifact(
            vec![super::super::encode_os_name(bundle_name)],
            plan.state.destination_parent_identity,
            super::super::ArtifactKind::Directory,
        ));
        let parent_path = plan.snapshot.bundle_directory.parent().unwrap();

        let journal = super::create_direct_journal(
            &plan.state.destination_parent,
            parent_path,
            &journal_name,
            record,
            None,
        )
        .unwrap_or_else(|error| panic!("journal creation failed: {:?}", error.code));

        assert!(journal.record.journal_identity.is_some());
    }

    #[test]
    fn direct_publication_writes_manifest_last_and_commits_source_backed_receipt() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let plan = direct_test_plan(root.path(), source_bytes, &trust);
        let bundle_path = plan.snapshot.bundle_directory().to_path_buf();
        let manifest_bytes = super::encode_manifest_for_plan(
            &plan.snapshot,
            plan.state.source_sha256,
            &[super::SplitManifestSegment {
                index: 0,
                name: "00".to_owned(),
                size: source_bytes.len() as u64,
                sha256: crate::Sha256Digest::digest(source_bytes),
            }],
        )
        .unwrap();
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);

        let result = super::execute(plan, &OperationSession::new(), None);

        assert!(
            result.failure().is_none(),
            "direct publication failed: {:?}",
            result.failure().map(|failure| failure.code())
        );
        assert_eq!(result.outcome(), Some(OperationOutcome::SplitCreated));
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::SourceBackedQualified)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ConfirmedAfterIssueAttempt)
        );
        let archive_status = result
            .split_archive_attribute_status()
            .expect("direct finalization result must be reported");
        let document = serde_json::to_value(&result).unwrap();
        assert_eq!(
            document["split_archive_attribute_status"].as_str(),
            Some(archive_status.as_str())
        );
        assert!(
            result
                .milestones()
                .contains(&OperationMilestone::ProvisionalOutputVisible)
        );
        assert!(!result.milestones().contains(&OperationMilestone::Published));
        assert_eq!(
            fs::read(bundle_path.join("game.nsp/00")).unwrap(),
            source_bytes
        );
        assert!(bundle_path.join("game.nsp.nscb-split.json").is_file());
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
    }

    #[test]
    fn completed_journal_is_preserved_when_destination_is_published_again() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let first_plan = direct_test_plan(root.path(), source_bytes, &trust);
        let bundle_path = first_plan.snapshot.bundle_directory().to_path_buf();
        let parent_path = bundle_path.parent().unwrap();

        let first = super::execute(first_plan, &OperationSession::new(), None);
        assert!(first.failure().is_none());
        let first_journal = direct_journal_path(parent_path);
        assert!(first_journal.is_file());

        fs::remove_dir_all(&bundle_path).unwrap();
        let second_plan = direct_test_plan(root.path(), source_bytes, &trust);
        let second = super::execute(second_plan, &OperationSession::new(), None);

        assert!(
            second.failure().is_none(),
            "second publication failed: {:?}",
            second.failure().map(|failure| failure.code())
        );
        assert_eq!(second.outcome(), Some(OperationOutcome::SplitCreated));
        let (_, second_journal_name) =
            super::direct_transaction_names_for_attempt(OsStr::new("output.bundle"), 1);
        let second_journal = parent_path.join(second_journal_name);
        assert!(first_journal.is_file());
        assert!(second_journal.is_file());
        assert!(bundle_path.join("game.nsp/00").is_file());
        assert!(bundle_path.join("game.nsp.nscb-split.json").is_file());
    }

    #[test]
    fn direct_skip_does_not_attribute_a_different_existing_receipt_to_this_operation() {
        let root = tempfile::tempdir().unwrap();
        let original_bytes = b"existing source-backed direct publication";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let original = super::execute(
            direct_test_plan(root.path(), original_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        let original_manifest = crate::Sha256Digest::digest(&direct_test_manifest(original_bytes));
        let receipt_before = trust.lookup(&original_manifest).unwrap().unwrap();
        let output_paths = original.split_output_paths().unwrap();
        let original_segment = output_paths.canonical_directory().join("00");
        assert_eq!(fs::read(&original_segment).unwrap(), original_bytes);

        let mut skipped_plan = direct_test_plan(root.path(), b"different source bytes", &trust);
        skipped_plan.snapshot.conflict_policy = ConflictPolicy::Skip;
        skipped_plan.state.skipped = true;
        skipped_plan.state.destination_identity =
            crate::file_identity::path_identity(&skipped_plan.snapshot.bundle_directory);
        let skipped = super::execute(skipped_plan, &OperationSession::new(), None);

        assert_eq!(original.failure(), None);
        assert_eq!(skipped.failure(), None);
        assert_eq!(skipped.outcome(), Some(OperationOutcome::Skipped));
        assert_eq!(
            skipped.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            skipped.split_publication_state(),
            Some(SplitPublicationState::NotVisible)
        );
        assert_eq!(
            skipped.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert_eq!(fs::read(&original_segment).unwrap(), original_bytes);
        assert_eq!(
            trust.lookup(&original_manifest).unwrap().unwrap(),
            receipt_before
        );
        assert!(
            trust
                .lookup(&crate::Sha256Digest::digest(&direct_test_manifest(
                    b"different source bytes"
                )))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn existing_direct_bundle_is_reverified_and_reuses_its_active_receipt() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let first = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        assert!(first.failure().is_none(), "{first:?}");
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        let receipt_before = trust.lookup(&manifest_sha256).unwrap().unwrap();

        let mut second_plan = direct_test_plan(root.path(), source_bytes, &trust);
        second_plan.state.destination_identity =
            crate::file_identity::path_identity(&second_plan.snapshot.bundle_directory);
        let second = super::execute(second_plan, &OperationSession::new(), None);

        assert!(first.failure().is_none());
        assert!(second.failure().is_none());
        assert_eq!(second.outcome(), Some(OperationOutcome::AlreadyUpToDate));
        assert_eq!(
            second.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            second.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ExistingActiveReceipt)
        );
        assert_eq!(second.split_archive_attribute_status(), None);
        assert_eq!(
            trust.lookup(&manifest_sha256).unwrap().unwrap(),
            receipt_before
        );
    }

    #[test]
    fn receipt_validation_state_requires_consistent_writer_signals() {
        use super::DirectReceiptValidationState::{self, Serialized, Unavailable};

        assert_eq!(
            DirectReceiptValidationState::from_writer_signals(true, true),
            Serialized
        );
        assert_eq!(
            DirectReceiptValidationState::from_writer_signals(false, false),
            Unavailable
        );
        assert_eq!(
            DirectReceiptValidationState::from_writer_signals(true, false),
            Unavailable
        );
        assert_eq!(
            DirectReceiptValidationState::from_writer_signals(false, true),
            Unavailable
        );
    }

    #[test]
    fn competing_writers_with_same_predecessor_report_competitor_separately() {
        let first_root = tempfile::tempdir().unwrap();
        let second_root = tempfile::tempdir().unwrap();
        let source_bytes = b"two destinations share one receipt predecessor";
        let trust = LocalSplitTrustStore::new(first_root.path().join("shared-state"));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let first_writer = RacingDirectTrustWriter {
            inner: trust.clone(),
            barrier: std::sync::Arc::clone(&barrier),
        };
        let second_writer = RacingDirectTrustWriter {
            inner: trust.clone(),
            barrier,
        };
        let first_plan = direct_test_plan(first_root.path(), source_bytes, &first_writer);
        let second_plan = direct_test_plan(second_root.path(), source_bytes, &second_writer);

        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| super::execute(first_plan, &OperationSession::new(), None));
            let second =
                scope.spawn(|| super::execute(second_plan, &OperationSession::new(), None));
            (first.join().unwrap(), second.join().unwrap())
        });

        for result in [&first, &second] {
            assert_eq!(result.failure(), None, "{result:?}");
            assert_eq!(result.outcome(), Some(OperationOutcome::SplitCreated));
            assert_eq!(
                result.split_receipt_commit_state(),
                Some(SplitReceiptCommitState::ConfirmedCommitted)
            );
        }
        let attributions = [
            first.split_receipt_attribution().unwrap(),
            second.split_receipt_attribution().unwrap(),
        ];
        assert_eq!(
            attributions
                .iter()
                .filter(|value| **value == SplitReceiptAttribution::ConfirmedAfterIssueAttempt)
                .count(),
            1
        );
        assert_eq!(
            attributions
                .iter()
                .filter(|value| **value == SplitReceiptAttribution::ExistingActiveReceipt)
                .count(),
            1
        );

        let mut confirmations = Vec::new();
        for root in [first_root.path(), second_root.path()] {
            let destination_parent = root.join("destination");
            let journal_path = direct_journal_path(&destination_parent);
            let journal = super::open_direct_journal_writer(
                &super::open_plan_directory(&destination_parent).unwrap(),
                &destination_parent,
                journal_path.file_name().unwrap(),
            )
            .unwrap();
            let evidence = journal.record.receipt_evidence.unwrap();
            assert_eq!(evidence.predecessor_revision, 0);
            assert_eq!(
                evidence.admission,
                super::super::JournalReceiptAdmission::Admitted
            );
            confirmations.push((evidence.issue_result, evidence.confirmation));
        }
        assert!(confirmations.contains(&(
            super::super::JournalReceiptIssueResult::Issued,
            super::super::JournalReceiptConfirmation::CurrentAttempt
        )));
        assert!(confirmations.contains(&(
            super::super::JournalReceiptIssueResult::StaleEvidence,
            super::super::JournalReceiptConfirmation::CompetingWriter
        )));
    }

    #[test]
    fn revocation_after_new_output_receipt_lookup_blocks_reuse_without_reissuing() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"receipt revoked during direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            OperationSession::new(),
            root.path().join("destination/output.bundle"),
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        writer.revoke_before_receipt_validation();

        let result = super::execute(
            direct_test_plan(root.path(), source_bytes, &writer),
            &OperationSession::new(),
            None,
        );

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::SplitTrustUnavailable)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(
            trust
                .lookup(&manifest_sha256)
                .unwrap()
                .unwrap()
                .is_revoked()
        );
        assert!(root.path().join("destination/output.bundle").is_dir());
        let destination_parent = root.path().join("destination");
        let journal_path = direct_journal_path(&destination_parent);
        assert!(journal_path.exists());
        let parent = super::open_plan_directory(&destination_parent).unwrap();
        let journal = super::open_direct_journal_writer(
            &parent,
            &destination_parent,
            journal_path.file_name().unwrap(),
        )
        .unwrap();
        assert_eq!(
            journal.record.phase,
            super::super::JournalPhase::ReceiptCommitRejected
        );
        let evidence = journal.record.receipt_evidence.unwrap();
        assert_eq!(
            evidence.admission,
            super::super::JournalReceiptAdmission::NotAdmitted
        );
        assert_eq!(
            evidence.observed_state,
            super::super::JournalReceiptObservedState::Revoked
        );
        assert_eq!(
            evidence.confirmation,
            super::super::JournalReceiptConfirmation::Rejected
        );
    }

    #[test]
    fn a_preexisting_revocation_allows_a_new_source_backed_split_receipt() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"reauthorize a new direct split after an earlier revocation";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        trust.revoke(&manifest_sha256).unwrap();
        let revoked_receipt = trust.lookup(&manifest_sha256).unwrap().unwrap();
        assert!(revoked_receipt.is_revoked());

        let result = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );

        assert_eq!(result.state(), crate::JobState::Succeeded);
        assert_eq!(result.failure(), None);
        assert_eq!(result.outcome(), Some(OperationOutcome::SplitCreated));
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ConfirmedAfterIssueAttempt)
        );
        let current_receipt = trust.lookup(&manifest_sha256).unwrap().unwrap();
        assert!(!current_receipt.is_revoked());

        let destination_parent = root.path().join("destination");
        let journal_path = direct_journal_path(&destination_parent);
        let parent = super::open_plan_directory(&destination_parent).unwrap();
        let journal = super::open_direct_journal_writer(
            &parent,
            &destination_parent,
            journal_path.file_name().unwrap(),
        )
        .unwrap();
        let evidence = journal.record.receipt_evidence.unwrap();
        assert_eq!(
            evidence.predecessor_revision,
            revoked_receipt.predecessor_revision()
        );
        assert_eq!(
            evidence.predecessor_state,
            super::super::JournalReceiptPredecessorState::Revoked
        );
        assert_eq!(
            evidence.admission,
            super::super::JournalReceiptAdmission::Admitted
        );
        assert_eq!(
            evidence.issue_result,
            super::super::JournalReceiptIssueResult::Issued
        );
        assert_eq!(
            evidence.confirmation,
            super::super::JournalReceiptConfirmation::CurrentAttempt
        );
    }

    #[test]
    fn receipt_validation_return_error_after_new_output_reuse_is_uncertain() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"receipt validation return failure after direct completion";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        let receipt_before = trust.lookup(&manifest_sha256).unwrap().unwrap();
        let bundle_path = root.path().join("destination/output.bundle");
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            OperationSession::new(),
            bundle_path.clone(),
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        writer.fail_after_receipt_validation();

        let result = super::execute(
            direct_test_plan(root.path(), source_bytes, &writer),
            &OperationSession::new(),
            None,
        );

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::Uncertain)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::ReceiptUncertain)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::Uncertain)
        );
        assert_eq!(
            trust.lookup(&manifest_sha256).unwrap().unwrap(),
            receipt_before
        );
        assert_eq!(
            fs::read(bundle_path.join("game.nsp/00")).unwrap(),
            source_bytes
        );
        let destination_parent = root.path().join("destination");
        let journal_path = direct_journal_path(&destination_parent);
        let journal = super::open_direct_journal_writer(
            &super::open_plan_directory(&destination_parent).unwrap(),
            &destination_parent,
            journal_path.file_name().unwrap(),
        )
        .unwrap();
        assert_eq!(journal.record.phase, super::super::JournalPhase::Completed);
        assert_eq!(
            journal.record.receipt_evidence.unwrap().confirmation,
            super::super::JournalReceiptConfirmation::ExistingActive
        );
    }

    #[test]
    fn rejected_receipt_journal_blocks_retry_and_preserves_provisional_output() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"keep rejected direct output for preservation-only recovery";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        let bundle_path = root.path().join("destination/output.bundle");
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            OperationSession::new(),
            bundle_path.clone(),
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        writer.revoke_before_receipt_validation();

        let first = super::execute(
            direct_test_plan(root.path(), source_bytes, &writer),
            &OperationSession::new(),
            None,
        );

        assert_eq!(
            first.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::SplitTrustUnavailable)
        );
        assert_eq!(first.outcome(), None);
        assert_eq!(
            first.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        let destination_parent = root.path().join("destination");
        let journal_path = direct_journal_path(&destination_parent);
        let segment_path = bundle_path.join("game.nsp/00");
        let manifest_path = bundle_path.join("game.nsp.nscb-split.json");
        let paths = [
            journal_path.clone(),
            bundle_path.clone(),
            segment_path.clone(),
            manifest_path.clone(),
        ];
        let before = paths
            .iter()
            .map(|path| {
                (
                    path.clone(),
                    crate::file_identity::path_identity(path),
                    fs::symlink_metadata(path).unwrap().len(),
                    path.is_file().then(|| fs::read(path).unwrap()),
                )
            })
            .collect::<Vec<_>>();
        let revoked_receipt = trust.lookup(&manifest_sha256).unwrap().unwrap();
        assert!(revoked_receipt.is_revoked());

        let retry = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );

        assert_eq!(
            retry.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(retry.state(), crate::JobState::Failed);
        assert_eq!(retry.outcome(), None);
        assert_eq!(
            trust.lookup(&manifest_sha256).unwrap(),
            Some(revoked_receipt)
        );
        for (path, identity, length, bytes) in &before {
            assert_eq!(
                crate::file_identity::path_identity(path),
                *identity,
                "{path:?}"
            );
            assert_eq!(
                fs::symlink_metadata(path).unwrap().len(),
                *length,
                "{path:?}"
            );
            if let Some(bytes) = bytes {
                assert_eq!(fs::read(path).unwrap(), *bytes, "{path:?}");
            }
            let relative = path.strip_prefix(root.path()).unwrap();
            let artifact = retry
                .artifacts()
                .iter()
                .find(|artifact| artifact.path().ends_with(relative))
                .unwrap_or_else(|| panic!("missing preserved artifact {path:?}"));
            assert!(artifact.retained(), "{path:?}");
        }
        assert_eq!(
            retry.retained_storage_bytes(),
            Some(
                fs::metadata(&journal_path).unwrap().len()
                    + fs::metadata(&segment_path).unwrap().len()
                    + fs::metadata(&manifest_path).unwrap().len()
            )
        );
    }

    #[test]
    fn revocation_after_already_up_to_date_lookup_prevents_completion() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"receipt revoked before already-up-to-date completion";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let first = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));
        let bundle_path = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();
        let destination_parent = bundle_path.parent().unwrap();
        let entries_before = fs::read_dir(destination_parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            OperationSession::new(),
            bundle_path.clone(),
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        writer.revoke_before_receipt_validation();
        let mut plan = direct_test_plan(root.path(), source_bytes, &writer);
        plan.state.destination_identity = crate::file_identity::path_identity(&bundle_path);

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::SplitTrustUnavailable)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(
            trust
                .lookup(&manifest_sha256)
                .unwrap()
                .unwrap()
                .is_revoked()
        );
        assert!(bundle_path.is_dir());
        assert_eq!(
            fs::read(bundle_path.join("game.nsp/00")).unwrap(),
            source_bytes
        );
        let entries_after = fs::read_dir(destination_parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries_after, entries_before);
    }

    #[test]
    fn receipt_validation_return_error_after_already_up_to_date_completion_is_uncertain() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"receipt validation can fail after its callback completes";
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let first = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.failure(), None, "{first:?}");
        let receipt_before = trust.lookup(&manifest_sha256).unwrap().unwrap();
        let bundle_path = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();
        let destination_parent = bundle_path.parent().unwrap();
        let entries_before = fs::read_dir(destination_parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            OperationSession::new(),
            bundle_path.clone(),
            source_bytes,
            direct_test_manifest(source_bytes),
            false,
            false,
        );
        writer.fail_after_receipt_validation();
        let mut plan = direct_test_plan(root.path(), source_bytes, &writer);
        plan.state.destination_identity = crate::file_identity::path_identity(&bundle_path);

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::Uncertain)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::ReceiptUncertain)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::Uncertain)
        );
        assert_eq!(
            trust.lookup(&manifest_sha256).unwrap().unwrap(),
            receipt_before
        );
        assert_eq!(
            fs::read(bundle_path.join("game.nsp/00")).unwrap(),
            source_bytes
        );
        let entries_after = fs::read_dir(destination_parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries_after, entries_before);
    }

    #[test]
    fn transferred_bundle_skips_without_mutating_destination_namespace() {
        let source_root = tempfile::tempdir().unwrap();
        let destination_root = tempfile::tempdir().unwrap();
        let source_bytes = b"skip a verified transfer in a clean parent";
        let trust = LocalSplitTrustStore::new(source_root.path().join("state"));
        let first = super::execute(
            direct_test_plan(source_root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));
        let source_bundle = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();
        let destination_parent = destination_root.path().join("destination");
        fs::create_dir_all(&destination_parent).unwrap();
        let shared_lock_namespace =
            destination_parent.join(super::super::SPLIT_LOCK_DIRECTORY_NAME);
        let receipt_lock_namespace =
            shared_lock_namespace.join(super::super::SPLIT_RECEIPT_LOCK_DIRECTORY_NAME);
        fs::create_dir_all(&receipt_lock_namespace).unwrap();
        let destination_bundle = destination_parent.join("output.bundle");
        fs::create_dir_all(destination_bundle.join("game.nsp")).unwrap();
        fs::copy(
            source_bundle.join("game.nsp/00"),
            destination_bundle.join("game.nsp/00"),
        )
        .unwrap();
        fs::copy(
            source_bundle.join("game.nsp.nscb-split.json"),
            destination_bundle.join("game.nsp.nscb-split.json"),
        )
        .unwrap();
        let destination_inner = destination_bundle.join("game.nsp");
        let destination_manifest = destination_bundle.join("game.nsp.nscb-split.json");
        let bundle_entries_before = fs::read_dir(&destination_bundle)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        let inner_entries_before = fs::read_dir(&destination_inner)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        let manifest_before = fs::read(&destination_manifest).unwrap();
        let entries_before = fs::read_dir(&destination_parent)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        let shared_lock_entries_before = fs::read_dir(&shared_lock_namespace)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        let receipt_lock_entries_before = fs::read_dir(&receipt_lock_namespace)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(shared_lock_entries_before.len(), 1);
        assert_eq!(
            shared_lock_entries_before[0].0,
            std::ffi::OsStr::new(super::super::SPLIT_RECEIPT_LOCK_DIRECTORY_NAME)
        );
        assert!(receipt_lock_entries_before.is_empty());
        let mut plan = direct_test_plan(destination_root.path(), source_bytes, &trust);
        plan.state.destination_identity = crate::file_identity::path_identity(&destination_bundle);
        plan.snapshot.conflict_policy = super::super::ConflictPolicy::Skip;

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(result.failure(), None);
        assert_eq!(result.outcome(), Some(OperationOutcome::Skipped));
        let entries_after = fs::read_dir(&destination_parent)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        let shared_lock_entries_after = fs::read_dir(&shared_lock_namespace)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        let receipt_lock_entries_after = fs::read_dir(&receipt_lock_namespace)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(entries_after, entries_before);
        assert_eq!(entries_before.len(), 2);
        let bundle_entries_after = fs::read_dir(&destination_bundle)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        let inner_entries_after = fs::read_dir(&destination_inner)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(bundle_entries_after, bundle_entries_before);
        assert_eq!(bundle_entries_before.len(), 2);
        assert_eq!(inner_entries_after, inner_entries_before);
        assert_eq!(inner_entries_before.len(), 1);
        assert_eq!(shared_lock_entries_after, shared_lock_entries_before);
        assert_eq!(receipt_lock_entries_after, receipt_lock_entries_before);
        assert!(!shared_lock_namespace.join("output.bundle").exists());
        assert!(!direct_journal_path(&destination_parent).exists());
        assert_eq!(fs::read(&destination_manifest).unwrap(), manifest_before);
        assert_eq!(
            fs::read(destination_bundle.join("game.nsp/00")).unwrap(),
            source_bytes
        );
    }

    #[test]
    fn transferred_bundle_skip_fails_closed_without_serialized_receipt_validation() {
        let source_root = tempfile::tempdir().unwrap();
        let destination_root = tempfile::tempdir().unwrap();
        let source_bytes = b"skip requires serialized receipt validation";
        let trust = LocalSplitTrustStore::new(source_root.path().join("state"));
        let first = super::execute(
            direct_test_plan(source_root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));
        let source_bundle = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();
        let destination_parent = destination_root.path().join("destination");
        fs::create_dir_all(&destination_parent).unwrap();
        let destination_bundle = destination_parent.join("output.bundle");
        fs::create_dir_all(destination_bundle.join("game.nsp")).unwrap();
        fs::copy(
            source_bundle.join("game.nsp/00"),
            destination_bundle.join("game.nsp/00"),
        )
        .unwrap();
        fs::copy(
            source_bundle.join("game.nsp.nscb-split.json"),
            destination_bundle.join("game.nsp.nscb-split.json"),
        )
        .unwrap();
        let entries_before = fs::read_dir(&destination_parent)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        let receipt_before = trust.lookup(&manifest_sha256).unwrap().unwrap();
        let writer = UnserializedDirectTrustWriter {
            inner: trust.clone(),
            issue_calls: AtomicUsize::new(0),
        };
        let mut plan = direct_test_plan(destination_root.path(), source_bytes, &writer);
        plan.state.destination_identity = crate::file_identity::path_identity(&destination_bundle);
        plan.snapshot.conflict_policy = super::super::ConflictPolicy::Skip;

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::PublicationUncertain
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(writer.issue_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            trust.lookup(&manifest_sha256).unwrap().unwrap(),
            receipt_before
        );
        let entries_after = fs::read_dir(&destination_parent)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(entries_after, entries_before);
        assert!(
            !destination_parent
                .join(super::super::SPLIT_LOCK_DIRECTORY_NAME)
                .exists()
        );
        assert_eq!(
            fs::read(destination_bundle.join("game.nsp/00")).unwrap(),
            source_bytes
        );
    }

    #[test]
    fn nonmatching_qualified_bundle_skip_does_not_mutate_destination_namespace() {
        let source_root = tempfile::tempdir().unwrap();
        let destination_root = tempfile::tempdir().unwrap();
        let transferred_source = b"qualified bundle from another source";
        let requested_source = b"different source must keep the qualified bundle";
        let trust = LocalSplitTrustStore::new(source_root.path().join("state"));
        let first = super::execute(
            direct_test_plan(source_root.path(), transferred_source, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));
        let source_bundle = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();

        let destination_parent = destination_root.path().join("destination");
        fs::create_dir_all(&destination_parent).unwrap();
        let destination_bundle = destination_parent.join("output.bundle");
        fs::create_dir_all(destination_bundle.join("game.nsp")).unwrap();
        fs::copy(
            source_bundle.join("game.nsp/00"),
            destination_bundle.join("game.nsp/00"),
        )
        .unwrap();
        fs::copy(
            source_bundle.join("game.nsp.nscb-split.json"),
            destination_bundle.join("game.nsp.nscb-split.json"),
        )
        .unwrap();
        let shared_lock_namespace =
            destination_parent.join(super::super::SPLIT_LOCK_DIRECTORY_NAME);
        fs::create_dir(&shared_lock_namespace).unwrap();
        fs::write(shared_lock_namespace.join("other.bundle"), []).unwrap();
        let lock_entries_before = fs::read_dir(&shared_lock_namespace)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        let entries_before = fs::read_dir(&destination_parent)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();
        let segment_before = fs::read(destination_bundle.join("game.nsp/00")).unwrap();
        let manifest_before =
            fs::read(destination_bundle.join("game.nsp.nscb-split.json")).unwrap();
        let mut plan = direct_test_plan(destination_root.path(), requested_source, &trust);
        plan.state.destination_identity = crate::file_identity::path_identity(&destination_bundle);
        plan.state.skipped = true;
        plan.snapshot.conflict_policy = super::super::ConflictPolicy::Skip;

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(result.failure(), None);
        assert_eq!(result.outcome(), Some(OperationOutcome::Skipped));
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::NotVisible)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert_eq!(
            fs::read_dir(&destination_parent)
                .unwrap()
                .map(|entry| {
                    let path = entry.unwrap().path();
                    (
                        path.file_name().unwrap().to_os_string(),
                        crate::file_identity::path_identity(&path),
                    )
                })
                .collect::<Vec<_>>(),
            entries_before
        );
        assert_eq!(
            fs::read_dir(&shared_lock_namespace)
                .unwrap()
                .map(|entry| {
                    let path = entry.unwrap().path();
                    (
                        path.file_name().unwrap().to_os_string(),
                        crate::file_identity::path_identity(&path),
                    )
                })
                .collect::<Vec<_>>(),
            lock_entries_before
        );
        assert!(!shared_lock_namespace.join("output.bundle").exists());
        assert!(
            !shared_lock_namespace
                .join(super::super::SPLIT_RECEIPT_LOCK_DIRECTORY_NAME)
                .exists()
        );
        assert!(!direct_journal_path(&destination_parent).exists());
        assert_eq!(
            fs::read(destination_bundle.join("game.nsp/00")).unwrap(),
            segment_before
        );
        assert_eq!(
            fs::read(destination_bundle.join("game.nsp.nscb-split.json")).unwrap(),
            manifest_before
        );

        let mut locked_plan = direct_test_plan(destination_root.path(), requested_source, &trust);
        locked_plan.state.destination_identity =
            crate::file_identity::path_identity(&destination_bundle);
        locked_plan.state.skipped = true;
        locked_plan.snapshot.conflict_policy = super::super::ConflictPolicy::Skip;
        let parent_path = locked_plan.snapshot.bundle_directory.parent().unwrap();
        let bundle_name = locked_plan.snapshot.bundle_directory.file_name().unwrap();
        let _held_lock = super::acquire_direct_destination_lock(
            &locked_plan.state.destination_parent,
            locked_plan.state.destination_parent_identity,
            parent_path,
            bundle_name,
            &OperationSession::new(),
        )
        .unwrap();
        let entries_with_lock = fs::read_dir(&destination_parent)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_os_string(),
                    crate::file_identity::path_identity(&path),
                )
            })
            .collect::<Vec<_>>();

        let locked_result = super::execute(locked_plan, &OperationSession::new(), None);

        assert_eq!(
            locked_result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::DestinationBusy)
        );
        assert_eq!(
            fs::read_dir(&destination_parent)
                .unwrap()
                .map(|entry| {
                    let path = entry.unwrap().path();
                    (
                        path.file_name().unwrap().to_os_string(),
                        crate::file_identity::path_identity(&path),
                    )
                })
                .collect::<Vec<_>>(),
            entries_with_lock
        );
        assert!(!direct_journal_path(&destination_parent).exists());
        assert_eq!(
            fs::read(destination_bundle.join("game.nsp/00")).unwrap(),
            segment_before
        );
        assert_eq!(
            fs::read(destination_bundle.join("game.nsp.nscb-split.json")).unwrap(),
            manifest_before
        );
    }

    #[test]
    fn nonmatching_qualified_skip_rejects_receipt_revoked_before_completion() {
        let source_root = tempfile::tempdir().unwrap();
        let destination_root = tempfile::tempdir().unwrap();
        let transferred_source = b"qualified bundle before skip revocation";
        let requested_source = b"different source must keep qualified bundle";
        let manifest_bytes = direct_test_manifest(transferred_source);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(source_root.path().join("state"));
        let first = super::execute(
            direct_test_plan(source_root.path(), transferred_source, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));
        let source_bundle = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();

        let destination_parent = destination_root.path().join("destination");
        let destination_bundle = destination_parent.join("output.bundle");
        fs::create_dir_all(destination_bundle.join("game.nsp")).unwrap();
        let segment_path = destination_bundle.join("game.nsp/00");
        fs::copy(source_bundle.join("game.nsp/00"), &segment_path).unwrap();
        fs::copy(
            source_bundle.join("game.nsp.nscb-split.json"),
            destination_bundle.join("game.nsp.nscb-split.json"),
        )
        .unwrap();
        let segment_before = fs::read(&segment_path).unwrap();
        let manifest_before =
            fs::read(destination_bundle.join("game.nsp.nscb-split.json")).unwrap();
        let session = OperationSession::new();
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            destination_bundle.clone(),
            &segment_before,
            manifest_bytes,
            false,
            false,
        );
        writer.revoke_before_receipt_validation();
        let mut plan = direct_test_plan(destination_root.path(), requested_source, &writer);
        plan.state.destination_identity = crate::file_identity::path_identity(&destination_bundle);
        plan.state.skipped = true;
        plan.snapshot.conflict_policy = super::super::ConflictPolicy::Skip;

        let result = super::execute(plan, &session, None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::DestinationConflict)
        );
        assert_eq!(result.outcome(), None);
        assert!(
            trust
                .lookup(&manifest_sha256)
                .unwrap()
                .is_some_and(|receipt| receipt.is_revoked())
        );
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(
            !destination_parent
                .join(super::super::SPLIT_LOCK_DIRECTORY_NAME)
                .exists()
        );
        assert!(!direct_journal_path(&destination_parent).exists());
        assert_eq!(fs::read(&segment_path).unwrap(), segment_before);
        assert_eq!(
            fs::read(destination_bundle.join("game.nsp.nscb-split.json")).unwrap(),
            manifest_before
        );
    }

    #[test]
    fn nonmatching_qualified_skip_completion_serializes_concurrent_revocation() {
        let source_root = tempfile::tempdir().unwrap();
        let destination_root = tempfile::tempdir().unwrap();
        let transferred_source = b"qualified bundle before concurrent skip revocation";
        let requested_source = b"different source must keep qualified bundle";
        let manifest_bytes = direct_test_manifest(transferred_source);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(source_root.path().join("state"));
        let first = super::execute(
            direct_test_plan(source_root.path(), transferred_source, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));
        let source_bundle = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();

        let destination_parent = destination_root.path().join("destination");
        let destination_bundle = destination_parent.join("output.bundle");
        fs::create_dir_all(destination_bundle.join("game.nsp")).unwrap();
        let segment_path = destination_bundle.join("game.nsp/00");
        fs::copy(source_bundle.join("game.nsp/00"), &segment_path).unwrap();
        fs::copy(
            source_bundle.join("game.nsp.nscb-split.json"),
            destination_bundle.join("game.nsp.nscb-split.json"),
        )
        .unwrap();
        let segment_before = fs::read(&segment_path).unwrap();
        let manifest_before =
            fs::read(destination_bundle.join("game.nsp.nscb-split.json")).unwrap();
        let session = OperationSession::new();
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            destination_bundle.clone(),
            &segment_before,
            manifest_bytes,
            false,
            false,
        );
        writer.race_revocation_during_receipt_validation(source_root.path().join("state/.lock"));
        let mut plan = direct_test_plan(destination_root.path(), requested_source, &writer);
        plan.state.destination_identity = crate::file_identity::path_identity(&destination_bundle);
        plan.state.skipped = true;
        plan.snapshot.conflict_policy = super::super::ConflictPolicy::Skip;

        let result = super::execute(plan, &session, None);

        assert_eq!(result.failure(), None, "{result:?}");
        assert_eq!(result.state(), crate::JobState::Succeeded);
        assert_eq!(result.outcome(), Some(OperationOutcome::Skipped));
        assert!(writer.revocation_lock_was_contended.load(Ordering::SeqCst));
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::NotVisible)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert!(
            trust
                .lookup(&manifest_sha256)
                .unwrap()
                .is_some_and(|receipt| receipt.is_revoked())
        );
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(
            !destination_parent
                .join(super::super::SPLIT_LOCK_DIRECTORY_NAME)
                .exists()
        );
        assert!(!direct_journal_path(&destination_parent).exists());
        assert_eq!(fs::read(&segment_path).unwrap(), segment_before);
        assert_eq!(
            fs::read(destination_bundle.join("game.nsp.nscb-split.json")).unwrap(),
            manifest_before
        );
    }

    #[test]
    fn nonmatching_qualified_skip_accepts_cancellation_before_completion() {
        let source_root = tempfile::tempdir().unwrap();
        let destination_root = tempfile::tempdir().unwrap();
        let transferred_source = b"qualified bundle before skip cancellation";
        let requested_source = b"different source for skip cancellation";
        let manifest_bytes = direct_test_manifest(transferred_source);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(source_root.path().join("state"));
        let first = super::execute(
            direct_test_plan(source_root.path(), transferred_source, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));
        let source_bundle = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();

        let destination_parent = destination_root.path().join("destination");
        let destination_bundle = destination_parent.join("output.bundle");
        fs::create_dir_all(destination_bundle.join("game.nsp")).unwrap();
        let segment_path = destination_bundle.join("game.nsp/00");
        fs::copy(source_bundle.join("game.nsp/00"), &segment_path).unwrap();
        fs::copy(
            source_bundle.join("game.nsp.nscb-split.json"),
            destination_bundle.join("game.nsp.nscb-split.json"),
        )
        .unwrap();
        let segment_before = fs::read(&segment_path).unwrap();
        let manifest_path = destination_bundle.join("game.nsp.nscb-split.json");
        let manifest_before = fs::read(&manifest_path).unwrap();
        let session = OperationSession::new();
        let mut plan = direct_test_plan_with_failpoint(
            destination_root.path(),
            requested_source,
            &trust,
            Some(SplitTestFailpoint::DirectCancelBeforeExistingBundleCompletion),
        );
        plan.state.destination_identity = crate::file_identity::path_identity(&destination_bundle);
        plan.state.skipped = true;
        plan.snapshot.conflict_policy = super::super::ConflictPolicy::Skip;

        let result = super::execute(plan, &session, None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::NotVisible)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert!(
            trust
                .lookup(&manifest_sha256)
                .unwrap()
                .is_some_and(|receipt| !receipt.is_revoked())
        );
        assert!(
            !destination_parent
                .join(super::super::SPLIT_LOCK_DIRECTORY_NAME)
                .exists()
        );
        assert!(!direct_journal_path(&destination_parent).exists());
        assert_eq!(fs::read(&segment_path).unwrap(), segment_before);
        assert_eq!(fs::read(&manifest_path).unwrap(), manifest_before);
    }

    #[test]
    fn nonmatching_qualified_skip_rejects_segment_changed_during_receipt_lookup() {
        let source_root = tempfile::tempdir().unwrap();
        let destination_root = tempfile::tempdir().unwrap();
        let transferred_source = b"qualified bundle source";
        let requested_source = b"different source must keep qualified bundle";
        let manifest_bytes = direct_test_manifest(transferred_source);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(source_root.path().join("state"));
        let first = super::execute(
            direct_test_plan(source_root.path(), transferred_source, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));
        let source_bundle = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();

        let destination_parent = destination_root.path().join("destination");
        fs::create_dir_all(destination_parent.join("output.bundle/game.nsp")).unwrap();
        let destination_bundle = destination_parent.join("output.bundle");
        let segment_path = destination_bundle.join("game.nsp/00");
        fs::copy(source_bundle.join("game.nsp/00"), &segment_path).unwrap();
        fs::copy(
            source_bundle.join("game.nsp.nscb-split.json"),
            destination_bundle.join("game.nsp.nscb-split.json"),
        )
        .unwrap();
        let segment_before = fs::read(&segment_path).unwrap();
        let session = OperationSession::new();
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            destination_bundle.clone(),
            &segment_before,
            manifest_bytes,
            false,
            false,
        );
        writer.mutate_segment_after_planning_lookup();
        let mut plan = direct_test_plan(destination_root.path(), requested_source, &writer);
        plan.state.destination_identity = crate::file_identity::path_identity(&destination_bundle);
        plan.state.skipped = true;
        plan.snapshot.conflict_policy = super::super::ConflictPolicy::Skip;

        let result = super::execute(plan, &session, None);

        assert_ne!(fs::read(segment_path).unwrap(), segment_before);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::DestinationConflict)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
        assert!(
            !destination_parent
                .join(super::super::SPLIT_LOCK_DIRECTORY_NAME)
                .exists()
        );
        assert!(fs::read_dir(&destination_parent).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".journal")
        }));
    }

    #[test]
    fn malformed_journal_preserves_all_observed_direct_artifacts_as_uncertain() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"keep every observed entry";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let mut plan = direct_test_plan(root.path(), source_bytes, &trust);
        let parent_path = plan.snapshot.bundle_directory.parent().unwrap();
        let bundle_name = plan.snapshot.bundle_directory.file_name().unwrap();
        let (_, journal_name) = super::direct_transaction_names(bundle_name);
        let journal_path = parent_path.join(&journal_name);
        plan.state.direct_journal_name = Some(journal_name);
        let bundle_path = plan.snapshot.bundle_directory.clone();
        let canonical_path = plan.snapshot.canonical_directory.clone();
        let segment_path = canonical_path.join("00");
        let unexpected_path = bundle_path.join("owner-data.bin");
        fs::write(&journal_path, b"malformed journal").unwrap();
        fs::create_dir_all(&canonical_path).unwrap();
        fs::write(&segment_path, b"partial segment").unwrap();
        fs::write(&unexpected_path, b"unrelated user data").unwrap();

        let (artifacts, unknown) =
            super::collect_direct_artifacts(&plan, SplitPublicationState::VisibleIncomplete);

        assert!(unknown);
        for path in [
            &journal_path,
            &bundle_path,
            &canonical_path,
            &segment_path,
            &unexpected_path,
        ] {
            assert!(
                artifacts.iter().any(|artifact| {
                    artifact.path() == path
                        && artifact.role()
                            == crate::operation::OperationArtifactRole::UncertainEntry
                        && artifact.retained()
                }),
                "missing retained uncertain artifact {path:?}"
            );
        }
        assert_eq!(fs::read(&journal_path).unwrap(), b"malformed journal");
        assert_eq!(fs::read(&segment_path).unwrap(), b"partial segment");
        assert_eq!(fs::read(&unexpected_path).unwrap(), b"unrelated user data");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_mounted_filesystem_identification_rejects_apfs() {
        let root = tempfile::tempdir().unwrap();
        let directory = super::open_plan_directory(root.path()).unwrap();

        assert_eq!(
            super::identify_macos(&directory),
            Ok(super::MountedFilesystem::Other)
        );
    }

    #[test]
    fn direct_publication_rejects_replaced_segment_before_receipt_admission() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let session = OperationSession::new();
        let bundle_path = root.path().join("destination/output.bundle");
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path,
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        writer.replace_segment_after_recovery_lookup();

        let plan = direct_test_plan(root.path(), source_bytes, &writer);
        let result = super::execute(plan, &session, None);

        assert!(writer.replacement_identity_changed.load(Ordering::SeqCst));
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::DestinationChanged)
        );
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
    }

    #[test]
    fn direct_publication_preserves_active_receipt_when_output_identity_changes() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
        let session = OperationSession::new();
        let bundle_path = root.path().join("destination/output.bundle");
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path,
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        writer.replace_segment_after_recovery_lookup();

        let plan = direct_test_plan(root.path(), source_bytes, &writer);
        let result = super::execute(plan, &session, None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::DestinationChanged)
        );
        assert!(writer.replacement_identity_changed.load(Ordering::SeqCst));
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        let receipt = trust.lookup(&manifest_sha256).unwrap().unwrap();
        assert!(!receipt.is_revoked());
    }

    #[test]
    fn new_output_completion_keeps_active_receipt_ahead_of_concurrent_revocation() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"completion serializes a revocation for new output";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        let session = OperationSession::new();
        let bundle_path = root.path().join("destination/output.bundle");
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path.clone(),
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        writer.race_revocation_during_receipt_validation(root.path().join("state/.lock"));

        let result = super::execute(
            direct_test_plan(root.path(), source_bytes, &writer),
            &session,
            None,
        );

        assert_eq!(result.failure(), None, "{result:?}");
        assert_eq!(result.state(), crate::JobState::Succeeded);
        assert_eq!(result.outcome(), Some(OperationOutcome::SplitCreated));
        assert!(writer.revocation_lock_was_contended.load(Ordering::SeqCst));
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::SourceBackedQualified)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ExistingActiveReceipt)
        );
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(
            trust
                .lookup(&manifest_sha256)
                .unwrap()
                .unwrap()
                .is_revoked()
        );
        assert!(bundle_path.join("game.nsp/00").is_file());
    }

    #[test]
    fn already_up_to_date_completion_keeps_active_receipt_ahead_of_concurrent_revocation() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"completion serializes a revocation for an existing output";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let first = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));
        let bundle_path = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            OperationSession::new(),
            bundle_path.clone(),
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        writer.race_revocation_during_receipt_validation(root.path().join("state/.lock"));
        let mut plan = direct_test_plan(root.path(), source_bytes, &writer);
        plan.state.destination_identity = crate::file_identity::path_identity(&bundle_path);

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(result.failure(), None, "{result:?}");
        assert_eq!(result.state(), crate::JobState::Succeeded);
        assert_eq!(result.outcome(), Some(OperationOutcome::AlreadyUpToDate));
        assert!(writer.revocation_lock_was_contended.load(Ordering::SeqCst));
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::SourceBackedQualified)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ExistingActiveReceipt)
        );
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(
            trust
                .lookup(&manifest_sha256)
                .unwrap()
                .unwrap()
                .is_revoked()
        );
        assert_eq!(
            fs::read(bundle_path.join("game.nsp/00")).unwrap(),
            source_bytes
        );
    }

    #[test]
    fn direct_publication_reuses_an_active_receipt_only_after_exact_manifest_installation() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let manifest_sha256 = seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        let session = OperationSession::new();
        let bundle_path = root.path().join("destination/output.bundle");
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path,
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        let plan = direct_test_plan(root.path(), source_bytes, &writer);

        let result = super::execute(plan, &session, None);

        assert!(result.failure().is_none());
        assert_eq!(result.outcome(), Some(OperationOutcome::SplitCreated));
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::SourceBackedQualified)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ExistingActiveReceipt)
        );
        assert!(
            writer
                .recovery_lookup_observed_exact_output
                .load(Ordering::SeqCst)
        );
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
    }

    #[test]
    fn active_receipt_does_not_qualify_output_changed_during_planning_lookup() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let first = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));

        let bundle_path = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();
        let session = OperationSession::new();
        let writer = DirectTestTrustWriter::new(
            trust,
            session.clone(),
            bundle_path.clone(),
            source_bytes,
            direct_test_manifest(source_bytes),
            false,
            false,
        );
        let mut plan = direct_test_plan(root.path(), source_bytes, &writer);
        plan.state.destination_identity =
            Some(crate::file_identity::path_identity(&bundle_path).unwrap());
        writer.mutate_segment_after_planning_lookup();

        let result = super::execute(plan, &session, None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::ValidationFailed)
        );
        assert_eq!(result.outcome(), None);
        assert_ne!(
            fs::read(bundle_path.join("game.nsp/00")).unwrap(),
            source_bytes
        );
        assert_eq!(
            fs::read(root.path().join("source/game.nsp")).unwrap(),
            source_bytes
        );
    }

    #[test]
    fn cancellation_after_existing_receipt_lookup_stops_completion() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let first = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));

        let bundle_path = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();
        let session = OperationSession::new();
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path.clone(),
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        let mut plan = direct_test_plan(root.path(), source_bytes, &writer);
        plan.state.destination_identity =
            Some(crate::file_identity::path_identity(&bundle_path).unwrap());
        writer.cancel_after_planning_lookup();

        let result = super::execute(plan, &session, None);

        assert_eq!(result.state(), crate::JobState::Cancelled);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert_eq!(result.outcome(), None);
        assert!(writer.cancellation_accepted.load(Ordering::SeqCst));
        assert!(bundle_path.is_dir());
        assert_eq!(
            fs::read(root.path().join("source/game.nsp")).unwrap(),
            source_bytes
        );
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
    }

    #[test]
    fn cancellation_before_new_output_receipt_validation_callback_is_accepted() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"cancel while revalidating receipt for new direct output";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        let receipt_before = trust.lookup(&manifest_sha256).unwrap().unwrap();
        let session = OperationSession::new();
        let bundle_path = root.path().join("destination/output.bundle");
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path.clone(),
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        writer.cancel_before_receipt_validation_callback();

        let result = super::execute(
            direct_test_plan(root.path(), source_bytes, &writer),
            &session,
            None,
        );

        assert_eq!(result.state(), crate::JobState::Cancelled);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert!(writer.cancellation_accepted.load(Ordering::SeqCst));
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert_eq!(
            trust.lookup(&manifest_sha256).unwrap(),
            Some(receipt_before)
        );
        assert!(bundle_path.join("game.nsp/00").is_file());
        let destination_parent = root.path().join("destination");
        let journal_path = direct_journal_path(&destination_parent);
        let parent = super::open_plan_directory(&destination_parent).unwrap();
        let journal = super::open_direct_journal_writer(
            &parent,
            &destination_parent,
            journal_path.file_name().unwrap(),
        )
        .unwrap();
        assert_eq!(journal.record.phase, super::super::JournalPhase::Verified);
        let evidence = journal.record.receipt_evidence.unwrap();
        assert_eq!(
            evidence.admission,
            super::super::JournalReceiptAdmission::NotAdmitted
        );
        assert_eq!(
            evidence.issue_result,
            super::super::JournalReceiptIssueResult::NotAttempted
        );
    }

    #[test]
    fn cancellation_before_already_up_to_date_receipt_validation_is_accepted() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"cancel while revalidating an existing direct receipt";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let first = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));
        let bundle_path = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();
        let destination_parent = bundle_path.parent().unwrap();
        let journal_path = direct_journal_path(destination_parent);
        let journal_before = fs::read(&journal_path).unwrap();
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        let receipt_before = trust.lookup(&manifest_sha256).unwrap().unwrap();
        let session = OperationSession::new();
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path.clone(),
            source_bytes,
            direct_test_manifest(source_bytes),
            false,
            false,
        );
        writer.cancel_before_receipt_validation_callback();
        let mut plan = direct_test_plan(root.path(), source_bytes, &writer);
        plan.state.destination_identity =
            Some(crate::file_identity::path_identity(&bundle_path).unwrap());

        let result = super::execute(plan, &session, None);

        assert_eq!(result.state(), crate::JobState::Cancelled);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert!(writer.cancellation_accepted.load(Ordering::SeqCst));
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert_eq!(
            trust.lookup(&manifest_sha256).unwrap(),
            Some(receipt_before)
        );
        assert_eq!(fs::read(&journal_path).unwrap(), journal_before);
        assert!(bundle_path.join("game.nsp/00").is_file());
    }

    #[test]
    fn cancellation_at_existing_bundle_completion_is_atomic_and_preserves_receipt() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let first = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );
        assert_eq!(first.outcome(), Some(OperationOutcome::SplitCreated));

        let bundle_path = first
            .split_output_paths()
            .unwrap()
            .bundle_directory()
            .to_path_buf();
        let session = OperationSession::new();
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path.clone(),
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        let mut plan = direct_test_plan_with_failpoint(
            root.path(),
            source_bytes,
            &writer,
            Some(SplitTestFailpoint::DirectCancelBeforeExistingBundleCompletion),
        );
        plan.state.destination_identity =
            Some(crate::file_identity::path_identity(&bundle_path).unwrap());

        let result = super::execute(plan, &session, None);

        assert_eq!(result.state(), crate::JobState::Cancelled);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::SourceBackedQualified)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ExistingActiveReceipt)
        );
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
        assert!(bundle_path.is_dir());
        assert_eq!(
            fs::read(root.path().join("source/game.nsp")).unwrap(),
            source_bytes
        );
    }

    #[test]
    fn active_prior_receipt_reuse_keeps_cancellation_open_until_completion() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let manifest_sha256 = seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        let session = OperationSession::new();
        let bundle_path = root.path().join("destination/output.bundle");
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path.clone(),
            source_bytes,
            manifest_bytes.clone(),
            false,
            false,
        );
        let plan = direct_test_plan_with_failpoint(
            root.path(),
            source_bytes,
            &writer,
            Some(super::super::SplitTestFailpoint::DirectCancelBeforeExistingReceiptCompletion),
        );

        let result = super::execute(plan, &session, None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::SourceBackedQualified)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ExistingActiveReceipt)
        );
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
        assert_eq!(
            fs::read(bundle_path.join("game.nsp.nscb-split.json")).unwrap(),
            manifest_bytes
        );
    }

    #[test]
    fn caller_cancellation_after_receipt_admission_does_not_abort_commit() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        let cancellation = crate::inspection::CancellationHandle::new();
        let session = OperationSession::new();
        let plan = direct_test_plan_with_failpoint(
            root.path(),
            source_bytes,
            &trust,
            Some(super::super::SplitTestFailpoint::DirectCancelAfterReceiptCommitAdmission),
        );

        let result = super::execute(plan, &session, Some(cancellation.clone()));

        assert!(cancellation.is_cancelled());
        assert_eq!(result.state(), crate::JobState::Succeeded);
        assert_eq!(result.failure(), None);
        assert_eq!(result.outcome(), Some(OperationOutcome::SplitCreated));
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ConfirmedAfterIssueAttempt)
        );
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
        assert!(!session.cancellation_requested().unwrap());
    }

    #[test]
    fn cancellation_after_existing_receipt_journal_completion_is_reported() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let manifest_sha256 = seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        let session = OperationSession::new();
        let bundle_path = root.path().join("destination/output.bundle");
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path,
            source_bytes,
            manifest_bytes,
            false,
            false,
        );
        let plan = direct_test_plan_with_failpoint(
            root.path(),
            source_bytes,
            &writer,
            Some(
                super::super::SplitTestFailpoint::DirectCancelAfterExistingReceiptJournalCompletion,
            ),
        );

        let result = super::execute(plan, &session, None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::SourceBackedQualified)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ExistingActiveReceipt)
        );
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
    }

    #[test]
    fn confirmed_receipt_remains_confirmed_when_journal_append_fails() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        let plan = direct_test_plan_with_failpoint(
            root.path(),
            source_bytes,
            &trust,
            Some(super::super::SplitTestFailpoint::DirectFailJournalAfterReceiptConfirmed),
        );

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedCommitted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::ReceiptUncertain)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ConfirmedAfterIssueAttempt)
        );
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
    }

    #[test]
    fn cancellation_before_receipt_admission_is_accepted_with_an_active_prior_receipt() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let manifest_sha256 = seed_active_receipt(&trust, source_bytes, &manifest_bytes);
        let session = OperationSession::new();
        let bundle_path = root.path().join("destination/output.bundle");
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            bundle_path.clone(),
            source_bytes,
            manifest_bytes.clone(),
            true,
            false,
        );
        let plan = direct_test_plan(root.path(), source_bytes, &writer);

        let result = super::execute(plan, &session, None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert!(
            writer
                .recovery_lookup_observed_exact_output
                .load(Ordering::SeqCst)
        );
        assert!(writer.cancellation_attempted.load(Ordering::SeqCst));
        assert!(writer.cancellation_accepted.load(Ordering::SeqCst));
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 0);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
        assert_eq!(
            fs::read(bundle_path.join("game.nsp.nscb-split.json")).unwrap(),
            manifest_bytes
        );
        assert_eq!(
            result.retained_storage_bytes(),
            Some(expected_direct_retained_bytes(
                &root.path().join("destination"),
                source_bytes,
                &manifest_bytes,
                true,
                true,
            ))
        );
    }

    #[test]
    fn cancellation_after_receipt_admission_is_refused_until_direct_commit_finishes() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let session = OperationSession::new();
        let writer = DirectTestTrustWriter::new(
            trust.clone(),
            session.clone(),
            root.path().join("destination/output.bundle"),
            source_bytes,
            manifest_bytes.clone(),
            false,
            true,
        );
        let plan = direct_test_plan(root.path(), source_bytes, &writer);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);

        let result = super::execute(plan, &session, None);

        assert!(result.failure().is_none());
        assert_eq!(result.outcome(), Some(OperationOutcome::SplitCreated));
        assert!(writer.cancellation_attempted.load(Ordering::SeqCst));
        assert!(!writer.cancellation_accepted.load(Ordering::SeqCst));
        assert_eq!(writer.receipt_commit_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::SourceBackedQualified)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::ConfirmedAfterIssueAttempt)
        );
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
    }

    #[test]
    fn direct_interruption_checkpoints_preserve_namespace_and_report_retained_bytes() {
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let cases = [
            (
                SplitTestFailpoint::DirectInterruptionAfterJournalCreate,
                false,
                false,
                false,
                false,
                SplitPublicationState::NotVisible,
            ),
            (
                SplitTestFailpoint::DirectInterruptionAfterUnboundJournalSync,
                false,
                false,
                false,
                false,
                SplitPublicationState::NotVisible,
            ),
            (
                SplitTestFailpoint::DirectInterruptionAfterOuterDirectorySync,
                true,
                false,
                false,
                false,
                SplitPublicationState::VisibleIncomplete,
            ),
            (
                SplitTestFailpoint::DirectInterruptionAfterSegmentsSync,
                true,
                true,
                true,
                false,
                SplitPublicationState::VisibleIncomplete,
            ),
            (
                SplitTestFailpoint::DirectInterruptionAfterManifestEntrySync,
                true,
                true,
                true,
                true,
                SplitPublicationState::VisibleIncomplete,
            ),
            (
                SplitTestFailpoint::DirectInterruptionAfterManifestVerification,
                true,
                true,
                true,
                true,
                SplitPublicationState::CompleteUnreceipted,
            ),
            (
                SplitTestFailpoint::DirectInterruptionBeforeReceiptAdmission,
                true,
                true,
                true,
                true,
                SplitPublicationState::CompleteUnreceipted,
            ),
            (
                SplitTestFailpoint::DirectInterruptionAfterReceiptCommitStarted,
                true,
                true,
                true,
                true,
                SplitPublicationState::CompleteUnreceipted,
            ),
        ];

        for (failpoint, outer, inner, segment, manifest, publication_state) in cases {
            let root = tempfile::tempdir().unwrap();
            let trust = LocalSplitTrustStore::new(root.path().join("state"));
            let plan =
                direct_test_plan_with_failpoint(root.path(), source_bytes, &trust, Some(failpoint));
            let destination_parent = root.path().join("destination");
            let bundle_path = destination_parent.join("output.bundle");
            let canonical_path = bundle_path.join("game.nsp");

            let result = super::execute(plan, &OperationSession::new(), None);

            assert_eq!(
                result.failure().map(|failure| failure.code()),
                Some(OperationFailureCode::PublicationFailed),
                "checkpoint {failpoint:?}"
            );
            assert_eq!(result.outcome(), None);
            assert_eq!(result.split_publication_state(), Some(publication_state));
            assert_eq!(
                result.split_receipt_commit_state(),
                Some(SplitReceiptCommitState::NotAttempted)
            );
            assert_eq!(
                result.split_receipt_attribution(),
                Some(SplitReceiptAttribution::NotAttempted)
            );
            assert_eq!(bundle_path.exists(), outer, "checkpoint {failpoint:?}");
            assert_eq!(canonical_path.exists(), inner, "checkpoint {failpoint:?}");
            assert_eq!(
                canonical_path.join("00").exists(),
                segment,
                "checkpoint {failpoint:?}"
            );
            assert_eq!(
                bundle_path.join("game.nsp.nscb-split.json").exists(),
                manifest,
                "checkpoint {failpoint:?}"
            );
            assert_eq!(
                result
                    .milestones()
                    .contains(&OperationMilestone::ProvisionalOutputVisible),
                outer,
                "checkpoint {failpoint:?}"
            );
            assert!(!result.milestones().contains(&OperationMilestone::Published));
            assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
            let unbound_journal =
                failpoint == SplitTestFailpoint::DirectInterruptionAfterUnboundJournalSync;
            let expected_retained_bytes = expected_direct_retained_bytes(
                &destination_parent,
                source_bytes,
                &manifest_bytes,
                segment,
                manifest,
            );
            match (unbound_journal, result.retained_storage_bytes()) {
                (true, None) => {}
                (false, Some(actual)) => assert_eq!(actual, expected_retained_bytes),
                (_, None) => assert!(
                    result
                        .artifacts()
                        .iter()
                        .any(|artifact| artifact.retained()),
                    "unknown retained storage must still report preserved artifacts: {:#?}",
                    result.artifacts()
                ),
                (true, Some(actual)) => {
                    panic!("unbound journal storage was incorrectly attributed: {actual} bytes")
                }
            }
            if unbound_journal {
                let journal_artifact = result
                    .artifacts()
                    .iter()
                    .find(|artifact| {
                        artifact.role() == crate::operation::OperationArtifactRole::UncertainEntry
                            && artifact.retained()
                            && artifact.path().extension() == Some(OsStr::new("journal"))
                    })
                    .expect("unbound journal is retained as uncertain data");
                let journal_bytes = fs::read(journal_artifact.path()).unwrap();
                let journal: super::super::JournalRecord =
                    serde_json::from_slice(&journal_bytes).unwrap();
                assert_eq!(journal.phase, super::super::JournalPhase::Prepared);
                assert!(journal.journal_identity.is_none());
                assert!(super::super::journal_record_is_valid(&journal));
            }
        }
    }

    #[test]
    fn direct_writer_completes_when_destination_returns_short_positive_writes() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = (0..97_u8).collect::<Vec<_>>();
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(&source_bytes));
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let result = super::execute(
            direct_test_plan_with_failpoint(
                root.path(),
                &source_bytes,
                &trust,
                Some(SplitTestFailpoint::DirectShortWrite),
            ),
            &OperationSession::new(),
            None,
        );

        assert_eq!(result.failure(), None, "{result:?}");
        assert_eq!(result.outcome(), Some(OperationOutcome::SplitCreated));
        assert_eq!(
            fs::read(root.path().join("destination/output.bundle/game.nsp/00")).unwrap(),
            source_bytes
        );
        assert!(trust.lookup(&manifest_sha256).unwrap().is_some());
    }

    #[test]
    fn direct_capacity_exhaustion_and_readback_mismatch_preserve_unqualified_output() {
        let source_bytes = b"a short synthetic stream large enough for a partial write";
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        for (failpoint, expected_failure) in [
            (
                SplitTestFailpoint::DirectFailSegmentCapacity,
                OperationFailureCode::InsufficientStorage,
            ),
            (
                SplitTestFailpoint::DirectCorruptSegmentBeforeReadback,
                OperationFailureCode::ValidationFailed,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let trust = LocalSplitTrustStore::new(root.path().join("state"));
            let result = super::execute(
                direct_test_plan_with_failpoint(root.path(), source_bytes, &trust, Some(failpoint)),
                &OperationSession::new(),
                None,
            );
            let destination_parent = root.path().join("destination");
            let bundle = destination_parent.join("output.bundle");
            let segment = bundle.join("game.nsp/00");

            assert_eq!(
                result.failure().map(|failure| failure.code()),
                Some(expected_failure),
                "{failpoint:?}: {result:?}"
            );
            assert_eq!(
                result.split_publication_state(),
                Some(SplitPublicationState::VisibleIncomplete)
            );
            assert_eq!(
                result.split_receipt_commit_state(),
                Some(SplitReceiptCommitState::NotAttempted)
            );
            assert!(segment.is_file());
            assert!(!bundle.join("game.nsp.nscb-split.json").exists());
            assert!(
                result
                    .artifacts()
                    .iter()
                    .any(|artifact| artifact.retained())
            );
            assert!(result.retained_storage_bytes().is_some());
            assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
            if failpoint == SplitTestFailpoint::DirectFailSegmentCapacity {
                assert_eq!(fs::metadata(segment).unwrap().len(), 31);
            } else {
                assert_ne!(fs::read(segment).unwrap(), source_bytes);
            }
        }
    }

    #[test]
    fn direct_injected_sync_errors_preserve_unqualified_output_without_issuing_receipts() {
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let cases = [
            (
                SplitTestFailpoint::DirectFailJournalFileSync,
                SplitPublicationState::NotVisible,
                false,
                false,
            ),
            (
                SplitTestFailpoint::DirectFailJournalDirectorySync,
                SplitPublicationState::NotVisible,
                false,
                false,
            ),
            (
                SplitTestFailpoint::DirectFailSegmentFileSync,
                SplitPublicationState::VisibleIncomplete,
                true,
                false,
            ),
            (
                SplitTestFailpoint::DirectFailSegmentDirectorySync,
                SplitPublicationState::VisibleIncomplete,
                true,
                false,
            ),
            (
                SplitTestFailpoint::DirectFailManifestFileSync,
                SplitPublicationState::VisibleIncomplete,
                true,
                true,
            ),
            (
                SplitTestFailpoint::DirectFailManifestDirectorySync,
                SplitPublicationState::VisibleIncomplete,
                true,
                true,
            ),
            (
                SplitTestFailpoint::DirectFailFinalizationDirectorySync,
                SplitPublicationState::CompleteUnreceipted,
                true,
                true,
            ),
        ];

        for (failpoint, publication_state, bundle_visible, manifest_visible) in cases {
            let root = tempfile::tempdir().unwrap();
            let trust = LocalSplitTrustStore::new(root.path().join("state"));
            let plan =
                direct_test_plan_with_failpoint(root.path(), source_bytes, &trust, Some(failpoint));
            let destination_parent = root.path().join("destination");
            let bundle_path = destination_parent.join("output.bundle");
            let canonical_path = bundle_path.join("game.nsp");

            let result = super::execute(plan, &OperationSession::new(), None);
            let expected_failure =
                if failpoint == SplitTestFailpoint::DirectFailFinalizationDirectorySync {
                    OperationFailureCode::PublicationUncertain
                } else {
                    OperationFailureCode::WriteFailed
                };

            assert_eq!(
                result.failure().map(|failure| failure.code()),
                Some(expected_failure),
                "sync failure {failpoint:?}"
            );
            assert_eq!(result.outcome(), None);
            assert_eq!(result.split_publication_state(), Some(publication_state));
            assert_eq!(
                result.split_receipt_commit_state(),
                Some(SplitReceiptCommitState::NotAttempted)
            );
            assert_eq!(
                result.split_receipt_attribution(),
                Some(SplitReceiptAttribution::NotAttempted)
            );
            assert_eq!(bundle_path.exists(), bundle_visible);
            assert_eq!(canonical_path.join("00").exists(), bundle_visible);
            assert_eq!(
                bundle_path.join("game.nsp.nscb-split.json").exists(),
                manifest_visible
            );
            assert!(
                result
                    .artifacts()
                    .iter()
                    .any(|artifact| artifact.retained())
            );
            assert!(!result.milestones().contains(&OperationMilestone::Published));
            assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
        }
    }

    #[test]
    fn direct_transaction_does_not_reserve_an_output_while_a_cooperating_writer_holds_its_lock() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"preserve the source bytes";
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let plan = direct_test_plan(root.path(), source_bytes, &trust);
        let destination_parent_path = root.path().join("destination");
        let destination_parent = super::open_plan_directory(&destination_parent_path).unwrap();
        let destination_parent_identity = handle_identity(&destination_parent).unwrap();
        let _other_writer = acquire_direct_destination_lock(
            &destination_parent,
            destination_parent_identity,
            &destination_parent_path,
            OsStr::new("output.bundle"),
            &OperationSession::new(),
        )
        .unwrap();

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::DestinationBusy)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::NotVisible)
        );
        assert!(!destination_parent_path.join("output.bundle").exists());
        assert_eq!(
            fs::read(root.path().join("source/game.nsp")).unwrap(),
            source_bytes
        );
        assert!(result.artifacts().is_empty());
    }

    #[test]
    fn direct_receipt_uncertainty_retains_output_and_does_not_claim_qualification() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"source-backed direct publication";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let writer = UnserializedDirectTrustWriter::new(trust.clone());
        let plan = direct_test_plan(root.path(), source_bytes, &writer);
        let destination_parent = root.path().join("destination");
        let bundle_path = destination_parent.join("output.bundle");

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::Uncertain)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::ReceiptUncertain)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::Uncertain)
        );
        assert_eq!(writer.issue_calls.load(Ordering::SeqCst), 1);
        let receipt = trust.lookup(&manifest_sha256).unwrap().unwrap();
        assert!(!receipt.is_revoked());
        assert_eq!(receipt.source_size_bytes(), source_bytes.len() as u64);
        assert_eq!(
            *receipt.source_sha256(),
            crate::Sha256Digest::digest(source_bytes)
        );
        assert_eq!(*receipt.manifest_sha256(), manifest_sha256);
        assert_eq!(
            fs::read(bundle_path.join("game.nsp.nscb-split.json")).unwrap(),
            manifest_bytes
        );
        let journal_path = direct_journal_path(&destination_parent);
        let journal = super::open_direct_journal_writer(
            &super::open_plan_directory(&destination_parent).unwrap(),
            &destination_parent,
            journal_path.file_name().unwrap(),
        )
        .unwrap();
        let receipt_evidence = journal.record.receipt_evidence.unwrap();
        assert_eq!(
            receipt_evidence.issue_result,
            super::super::JournalReceiptIssueResult::Issued
        );
        assert_eq!(
            receipt_evidence.confirmation,
            super::super::JournalReceiptConfirmation::Uncertain
        );
        assert_eq!(
            result.retained_storage_bytes(),
            Some(expected_direct_retained_bytes(
                &destination_parent,
                source_bytes,
                &manifest_bytes,
                true,
                true,
            ))
        );
    }

    #[test]
    fn stale_evidence_rejection_is_definite_without_an_active_receipt() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"stale predecessor with no active receipt";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let unrelated_manifest = crate::Sha256Digest::digest(b"initialize serialized trust store");
        trust
            .issue(SplitTrustReceipt::new(
                unrelated_manifest,
                1,
                crate::Sha256Digest::digest(b"unrelated source"),
            ))
            .unwrap();
        let writer = SerializedStaleEvidenceRejectingTrustWriter {
            inner: trust.clone(),
            issue_calls: AtomicUsize::new(0),
        };

        let result = super::execute(
            direct_test_plan(root.path(), source_bytes, &writer),
            &OperationSession::new(),
            None,
        );

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::SplitTrustUnavailable)
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedUncommitted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert_eq!(writer.issue_calls.load(Ordering::SeqCst), 1);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
        let destination_parent = root.path().join("destination");
        let journal_path = direct_journal_path(&destination_parent);
        let journal = super::open_direct_journal_writer(
            &super::open_plan_directory(&destination_parent).unwrap(),
            &destination_parent,
            journal_path.file_name().unwrap(),
        )
        .unwrap();
        assert_eq!(
            journal.record.phase,
            super::super::JournalPhase::ReceiptCommitRejected
        );
        let receipt_evidence = journal.record.receipt_evidence.unwrap();
        assert_eq!(
            receipt_evidence.admission,
            super::super::JournalReceiptAdmission::Admitted
        );
        assert_eq!(
            receipt_evidence.issue_result,
            super::super::JournalReceiptIssueResult::StaleEvidence
        );
        assert_eq!(
            receipt_evidence.observed_state,
            super::super::JournalReceiptObservedState::Absent
        );
        assert_eq!(
            receipt_evidence.confirmation,
            super::super::JournalReceiptConfirmation::Rejected
        );
    }

    #[test]
    fn stale_rejection_journal_sync_failure_preserves_definite_uncommitted_state() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"stale predecessor after revocation";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let unrelated_manifest = crate::Sha256Digest::digest(b"initialized trust store");
        trust
            .issue(SplitTrustReceipt::new(
                unrelated_manifest,
                1,
                crate::Sha256Digest::digest(b"unrelated source"),
            ))
            .unwrap();
        let writer = SerializedStaleEvidenceRejectingTrustWriter {
            inner: trust.clone(),
            issue_calls: AtomicUsize::new(0),
        };
        let plan = direct_test_plan_with_failpoint(
            root.path(),
            source_bytes,
            &writer,
            Some(SplitTestFailpoint::DirectFailJournalAfterReceiptRejected),
        );

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::ConfirmedUncommitted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert_eq!(writer.issue_calls.load(Ordering::SeqCst), 1);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
        assert!(
            result
                .artifacts()
                .iter()
                .any(|artifact| artifact.retained())
        );
        let journal_path = direct_journal_path(&root.path().join("destination"));
        let journal_bytes = fs::read(journal_path).unwrap();
        let last_record_bytes = journal_bytes
            .split(|byte| *byte == b'\n')
            .rfind(|line| !line.is_empty())
            .unwrap();
        let journal: super::super::JournalRecord =
            serde_json::from_slice(last_record_bytes).unwrap();
        assert_eq!(
            journal.phase,
            super::super::JournalPhase::ReceiptCommitRejected
        );
        assert_eq!(
            journal.receipt_evidence.unwrap().confirmation,
            super::super::JournalReceiptConfirmation::Rejected
        );
    }

    #[test]
    fn stale_rejection_with_unavailable_receipt_lookup_is_uncertain() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"stale predecessor with unavailable confirmation";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let unrelated_manifest = crate::Sha256Digest::digest(b"initialize serialized trust store");
        trust
            .issue(SplitTrustReceipt::new(
                unrelated_manifest,
                1,
                crate::Sha256Digest::digest(b"unrelated source"),
            ))
            .unwrap();
        let writer = SerializedStaleEvidenceUnavailableLookupWriter {
            inner: trust.clone(),
            issue_calls: AtomicUsize::new(0),
        };
        let plan = direct_test_plan(root.path(), source_bytes, &writer);

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::Uncertain)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::ReceiptUncertain)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::Uncertain)
        );
        assert_eq!(writer.issue_calls.load(Ordering::SeqCst), 1);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
        assert!(
            result
                .artifacts()
                .iter()
                .any(|artifact| artifact.retained())
        );

        let journal_path = direct_journal_path(&root.path().join("destination"));
        let journal_bytes = fs::read(journal_path).unwrap();
        let last_record = journal_bytes
            .split(|byte| *byte == b'\n')
            .rfind(|line| !line.is_empty())
            .unwrap();
        let journal: super::super::JournalRecord = serde_json::from_slice(last_record).unwrap();
        assert_eq!(journal.phase, super::super::JournalPhase::Uncertain);
        let receipt_evidence = journal.receipt_evidence.unwrap();
        assert_eq!(
            receipt_evidence.issue_result,
            super::super::JournalReceiptIssueResult::StaleEvidence
        );
        assert_eq!(
            receipt_evidence.observed_state,
            super::super::JournalReceiptObservedState::Unavailable
        );
        assert_eq!(
            receipt_evidence.confirmation,
            super::super::JournalReceiptConfirmation::Uncertain
        );
    }

    #[test]
    fn unserialized_stale_rejection_preserves_uncertain_output() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"unserialized stale evidence with failed journal";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let writer = StaleEvidenceRejectingTrustWriter {
            inner: trust.clone(),
            issue_calls: AtomicUsize::new(0),
        };
        let plan = direct_test_plan(root.path(), source_bytes, &writer);

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::Uncertain)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::ReceiptUncertain)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::Uncertain)
        );
        assert_eq!(writer.issue_calls.load(Ordering::SeqCst), 1);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
        assert!(
            result
                .artifacts()
                .iter()
                .any(|artifact| artifact.retained())
        );
        let journal_path = direct_journal_path(&root.path().join("destination"));
        let journal_bytes = fs::read(journal_path).unwrap();
        let last_record_bytes = journal_bytes
            .split(|byte| *byte == b'\n')
            .rfind(|line| !line.is_empty())
            .unwrap();
        let journal: super::super::JournalRecord =
            serde_json::from_slice(last_record_bytes).unwrap();
        assert_eq!(journal.phase, super::super::JournalPhase::Uncertain);
        let receipt_evidence = journal.receipt_evidence.unwrap();
        assert_eq!(
            receipt_evidence.issue_result,
            super::super::JournalReceiptIssueResult::StaleEvidence
        );
        assert_eq!(
            receipt_evidence.observed_state,
            super::super::JournalReceiptObservedState::Absent
        );
        assert_eq!(
            receipt_evidence.confirmation,
            super::super::JournalReceiptConfirmation::Uncertain
        );
    }

    #[test]
    fn attribute_only_finalization_failures_continue_after_verified_sync() {
        for (failpoint, expected_failure, expected_status) in [
            (
                SplitTestFailpoint::DirectFailArchiveAttributeRead,
                super::super::JournalArchiveFailure::AttributeReadFailed,
                "attribute_read_failed",
            ),
            (
                SplitTestFailpoint::DirectFailArchiveAttributeSet,
                super::super::JournalArchiveFailure::AttributeSetFailed,
                "attribute_set_failed",
            ),
            (
                SplitTestFailpoint::DirectFailArchiveAttributeReadback,
                super::super::JournalArchiveFailure::AttributeReadbackFailed,
                "attribute_readback_failed",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let source_bytes = b"archive attribute failure leaves bytes independently qualified";
            let manifest_bytes = direct_test_manifest(source_bytes);
            let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
            let trust = LocalSplitTrustStore::new(root.path().join("state"));
            let result = super::execute(
                direct_test_plan_with_failpoint(root.path(), source_bytes, &trust, Some(failpoint)),
                &OperationSession::new(),
                None,
            );

            assert_eq!(result.failure(), None, "{result:?}");
            assert_eq!(result.outcome(), Some(OperationOutcome::SplitCreated));
            let archive_status = result.split_archive_attribute_status().unwrap();
            assert_eq!(archive_status.as_str(), expected_status);
            let result_json = serde_json::to_value(&result).unwrap();
            assert_eq!(
                result_json["split_archive_attribute_status"].as_str(),
                Some(expected_status)
            );
            assert_eq!(
                result.split_publication_state(),
                Some(SplitPublicationState::SourceBackedQualified)
            );
            let receipt = trust.lookup(&manifest_sha256).unwrap().unwrap();
            assert!(!receipt.is_revoked());
            let destination_parent = root.path().join("destination");
            let journal_path = direct_journal_path(&destination_parent);
            let journal = super::open_direct_journal_writer(
                &super::open_plan_directory(&destination_parent).unwrap(),
                &destination_parent,
                journal_path.file_name().unwrap(),
            )
            .unwrap();
            assert_eq!(
                journal.record.archive_outcome,
                Some(super::super::JournalArchiveOutcome::Failure(
                    expected_failure
                ))
            );
            assert_eq!(
                journal.record.receipt_evidence.unwrap().confirmation,
                super::super::JournalReceiptConfirmation::CurrentAttempt
            );
        }
    }

    #[test]
    fn attribute_failure_and_required_sync_failure_remain_distinguishable() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"attribute and required sync failures remain observable";
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let result = super::execute(
            direct_test_plan_with_failpoint(
                root.path(),
                source_bytes,
                &trust,
                Some(
                    SplitTestFailpoint::DirectFailArchiveAttributeReadAndFinalizationDirectorySync,
                ),
            ),
            &OperationSession::new(),
            None,
        );

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(
            result
                .split_archive_attribute_status()
                .map(|status| status.as_str()),
            Some("attribute_read_failed")
        );
        assert_eq!(
            serde_json::to_value(&result).unwrap()["split_archive_attribute_status"],
            "attribute_read_failed"
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        assert!(
            result
                .artifacts()
                .iter()
                .any(|artifact| artifact.retained())
        );
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());

        let journal_bytes =
            fs::read(direct_journal_path(&root.path().join("destination"))).unwrap();
        let last_record = journal_bytes
            .split(|byte| *byte == b'\n')
            .rfind(|line| !line.is_empty())
            .unwrap();
        let journal: super::super::JournalRecord = serde_json::from_slice(last_record).unwrap();
        assert_eq!(
            journal.archive_outcome,
            Some(super::super::JournalArchiveOutcome::Failure(
                super::super::JournalArchiveFailure::AttributeReadFailed
            ))
        );
    }

    #[test]
    fn observed_archive_attribute_failure_survives_journal_append_uncertainty() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"archive failure remains visible when journal confirmation fails";
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let result = super::execute(
            direct_test_plan_with_failpoint(
                root.path(),
                source_bytes,
                &trust,
                Some(SplitTestFailpoint::DirectFailArchiveOutcomeJournalAppend),
            ),
            &OperationSession::new(),
            None,
        );

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert_eq!(
            result
                .split_archive_attribute_status()
                .map(|status| status.as_str()),
            Some("attribute_read_failed")
        );
        assert_eq!(
            serde_json::to_value(&result).unwrap()["split_archive_attribute_status"],
            "attribute_read_failed"
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        assert!(
            result
                .artifacts()
                .iter()
                .any(|artifact| artifact.retained())
        );
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
    }

    #[test]
    fn integrity_finalization_failure_blocks_receipt_issuance() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"integrity failure must remain unqualified";
        let manifest_bytes = direct_test_manifest(source_bytes);
        let manifest_sha256 = crate::Sha256Digest::digest(&manifest_bytes);
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let result = super::execute(
            direct_test_plan_with_failpoint(
                root.path(),
                source_bytes,
                &trust,
                Some(SplitTestFailpoint::DirectFailArchiveIntegrity),
            ),
            &OperationSession::new(),
            None,
        );

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::ValidationFailed),
            "{result:?}"
        );
        assert_eq!(result.outcome(), None);
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::CompleteUnreceipted)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert_eq!(
            result.split_receipt_attribution(),
            Some(SplitReceiptAttribution::NotAttempted)
        );
        assert_eq!(result.split_archive_attribute_status(), None);
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());

        let destination_parent = root.path().join("destination");
        let journal_path = direct_journal_path(&destination_parent);
        let journal = super::open_direct_journal_writer(
            &super::open_plan_directory(&destination_parent).unwrap(),
            &destination_parent,
            journal_path.file_name().unwrap(),
        )
        .unwrap();
        assert_eq!(
            journal.record.archive_outcome,
            Some(super::super::JournalArchiveOutcome::Failure(
                super::super::JournalArchiveFailure::InvalidSplitSet
            ))
        );
        assert!(journal_path.exists());
        assert!(destination_parent.join("output.bundle").exists());
    }

    const DIRECT_PROCESS_LOSS_ROOT: &str = "NSCB_TEST_DIRECT_PROCESS_LOSS_ROOT";
    const DIRECT_PROCESS_LOSS_CHECKPOINT: &str = super::DIRECT_PROCESS_LOSS_CHECKPOINT_ENV;
    const DIRECT_PROCESS_LOSS_MARKER: &str = super::DIRECT_PROCESS_LOSS_MARKER_ENV;

    fn terminate_process_at_checkpoint(
        root: &std::path::Path,
        checkpoint: &str,
    ) -> std::process::ExitStatus {
        let marker = root.join("process-loss-checkpoint.marker");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "split_operation::direct_fat32::tests::direct_process_loss_child_waits_at_requested_checkpoint",
                "--nocapture",
            ])
            .env(DIRECT_PROCESS_LOSS_ROOT, root)
            .env(DIRECT_PROCESS_LOSS_CHECKPOINT, checkpoint)
            .env(DIRECT_PROCESS_LOSS_MARKER, &marker)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while fs::read(&marker).ok().as_deref() != Some(checkpoint.as_bytes()) {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("child exited before {checkpoint}: {status}");
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("child did not reach {checkpoint} before the deadline");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(fs::read(&marker).unwrap(), checkpoint.as_bytes());
        child.kill().unwrap();
        child.wait().unwrap()
    }

    #[test]
    fn direct_process_loss_child_can_be_killed_at_segments_sync() {
        let root = tempfile::tempdir().unwrap();
        let status = terminate_process_at_checkpoint(root.path(), "segments-directory-synced");
        assert!(!status.success(), "the parent must terminate the child");
    }

    #[test]
    fn direct_process_loss_checkpoint_requires_serialized_receipt_confirmation() {
        let root = tempfile::tempdir().unwrap();
        let marker = root.path().join("process-loss-checkpoint.marker");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "split_operation::direct_fat32::tests::direct_process_loss_child_with_unserialized_store_observes_uncertainty",
                "--nocapture",
            ])
            .env(DIRECT_PROCESS_LOSS_ROOT, root.path())
            .env(DIRECT_PROCESS_LOSS_CHECKPOINT, "receipt-store-committed")
            .env(DIRECT_PROCESS_LOSS_MARKER, &marker)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if marker.exists() {
                let _ = child.kill();
                let _ = child.wait();
                panic!("receipt-store checkpoint fired without serialized confirmation");
            }
            if let Some(status) = child.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "child failed before confirming uncertainty: {status}"
                );
                assert!(!marker.exists());
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("child did not finish without reaching the receipt-store checkpoint");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn direct_process_loss_child_with_unserialized_store_observes_uncertainty() {
        let Some(root) = std::env::var_os(DIRECT_PROCESS_LOSS_ROOT) else {
            return;
        };
        let root = PathBuf::from(root);
        let source_bytes = b"process loss preserves the synced provisional publication";
        let trust = LocalSplitTrustStore::new(root.join("state"));
        let writer = UnserializedDirectTrustWriter::new(trust);
        let plan = direct_test_plan_with_failpoint(
            &root,
            source_bytes,
            &writer,
            Some(SplitTestFailpoint::DirectProcessLossAtCheckpoint),
        );

        let result = super::execute(plan, &OperationSession::new(), None);

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
    }

    #[test]
    fn direct_process_loss_child_waits_at_requested_checkpoint() {
        let Some(root) = std::env::var_os(DIRECT_PROCESS_LOSS_ROOT) else {
            return;
        };
        let checkpoint = std::env::var(DIRECT_PROCESS_LOSS_CHECKPOINT)
            .expect("parent selects the process-loss checkpoint");
        let root = PathBuf::from(root);
        let source_bytes = b"process loss preserves the synced provisional publication";
        let trust = LocalSplitTrustStore::new(root.join("state"));
        let plan = direct_test_plan_with_failpoint(
            &root,
            source_bytes,
            &trust,
            Some(SplitTestFailpoint::DirectProcessLossAtCheckpoint),
        );

        let _ = super::execute(plan, &OperationSession::new(), None);
        panic!("the child passed the requested process-loss checkpoint: {checkpoint}");
    }

    #[test]
    fn direct_process_loss_preserves_entries_on_the_next_production_execution() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"process loss preserves the synced provisional publication";
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        let child_status =
            terminate_process_at_checkpoint(root.path(), "manifest-directory-synced");
        assert!(
            !child_status.success(),
            "the parent must terminate the child without normal test unwinding"
        );

        let destination_parent = root.path().join("destination");
        let bundle = destination_parent.join("output.bundle");
        let paths = [
            direct_journal_path(&destination_parent),
            bundle.clone(),
            bundle.join("game.nsp"),
            bundle.join("game.nsp/00"),
            bundle.join("game.nsp.nscb-split.json"),
        ];
        let before = paths
            .iter()
            .map(|path| {
                (
                    crate::file_identity::path_identity(path),
                    fs::symlink_metadata(path)
                        .ok()
                        .map(|metadata| metadata.len()),
                    path.is_file().then(|| fs::read(path).unwrap()),
                )
            })
            .collect::<Vec<_>>();
        assert!(paths.iter().all(|path| path.exists()));
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());

        let result = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );

        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::PublicationUncertain)
        );
        assert!(
            result
                .artifacts()
                .iter()
                .any(|artifact| artifact.retained())
        );
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
        for (path, (identity, length, bytes)) in paths.iter().zip(before) {
            assert_eq!(
                crate::file_identity::path_identity(path),
                identity,
                "{path:?}"
            );
            assert_eq!(
                fs::symlink_metadata(path)
                    .ok()
                    .map(|metadata| metadata.len()),
                length,
                "{path:?}"
            );
            if let Some(bytes) = bytes {
                assert_eq!(fs::read(path).unwrap(), bytes, "{path:?}");
            }
        }
    }

    #[test]
    fn direct_process_loss_at_each_durable_checkpoint_and_receipt_admission_boundary_recovers_without_false_completion()
     {
        let checkpoints = [
            ("unbound-journal-synced", false, false),
            ("journal-prepared-bound", false, false),
            ("provisional-output-journal-synced", false, false),
            ("outer-directory-synced", false, false),
            ("staging-journal-synced", false, false),
            ("segment-file-synced", false, false),
            ("segments-directory-synced", false, false),
            ("manifest-file-synced", false, false),
            ("manifest-directory-synced", false, false),
            ("verified-journal-synced", false, false),
            ("archive-outcome-journal-synced", false, false),
            ("finalization-directories-synced", false, false),
            ("receipt-admitted", false, false),
            ("receipt-commit-started-journal-synced", false, false),
            ("trust-commit-pending-synced", true, false),
            ("trust-receipt-synced", true, false),
            ("trust-authority-index-synced", true, false),
            ("trust-continuity-index-synced", true, false),
            ("trust-commit-pending-removed", true, false),
            ("receipt-store-committed", true, false),
            ("receipt-committed-journal-synced", true, false),
            ("completed-journal-synced", true, true),
        ];

        for (checkpoint, receipt_expected, completed) in checkpoints {
            let root = tempfile::tempdir().unwrap();
            let source_bytes = b"process loss preserves the synced provisional publication";
            let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
            let status = terminate_process_at_checkpoint(root.path(), checkpoint);
            assert!(!status.success(), "parent must kill child at {checkpoint}");

            let destination_parent = root.path().join("destination");
            let bundle = destination_parent.join("output.bundle");
            let paths = [
                direct_journal_path(&destination_parent),
                bundle.clone(),
                bundle.join("game.nsp"),
                bundle.join("game.nsp/00"),
                bundle.join("game.nsp.nscb-split.json"),
            ];
            let before = paths
                .iter()
                .map(|path| {
                    (
                        crate::file_identity::path_identity(path),
                        fs::symlink_metadata(path)
                            .ok()
                            .map(|metadata| metadata.len()),
                        path.is_file().then(|| fs::read(path).unwrap()),
                    )
                })
                .collect::<Vec<_>>();
            assert!(before[0].0.is_some(), "{checkpoint}: journal is retained");

            let trust = LocalSplitTrustStore::new(root.path().join("state"));
            let mut plan = direct_test_plan(root.path(), source_bytes, &trust);
            if bundle.exists() {
                let identity = crate::file_identity::path_identity(&bundle).unwrap();
                plan.state.destination_identity = Some(identity);
                plan.snapshot.destination_baseline = SplitBundleBaseline::Existing {
                    identity: identity.fingerprint(),
                };
            }
            let result = super::execute(plan, &OperationSession::new(), None);

            assert_eq!(
                trust.lookup(&manifest_sha256).unwrap().is_some(),
                receipt_expected,
                "receipt state after {checkpoint}: {result:?}"
            );
            if completed {
                assert_eq!(
                    result.outcome(),
                    Some(OperationOutcome::AlreadyUpToDate),
                    "{checkpoint}: {result:?}"
                );
                assert_eq!(
                    result.split_receipt_attribution(),
                    Some(SplitReceiptAttribution::ExistingActiveReceipt)
                );
            } else {
                assert_ne!(result.outcome(), Some(OperationOutcome::SplitCreated));
                assert!(
                    result.failure().is_some()
                        || (receipt_expected
                            && result.outcome() == Some(OperationOutcome::AlreadyUpToDate)),
                    "{checkpoint}: {result:?}"
                );
                assert_ne!(
                    result.split_receipt_attribution(),
                    Some(SplitReceiptAttribution::ConfirmedAfterIssueAttempt),
                    "matching receipt bytes cannot attribute issuance to the interrupted attempt"
                );
                if result.outcome() == Some(OperationOutcome::AlreadyUpToDate) {
                    assert!(
                        receipt_expected,
                        "{checkpoint}: recovery must not qualify output without an active receipt"
                    );
                    assert_eq!(
                        result.split_receipt_attribution(),
                        Some(SplitReceiptAttribution::ExistingActiveReceipt),
                        "{checkpoint}: AlreadyUpToDate requires authoritative active-receipt attribution"
                    );
                }
            }
            assert!(!result.milestones().contains(&OperationMilestone::Published));
            for (path, (identity, length, bytes)) in paths.iter().zip(before) {
                assert_eq!(
                    crate::file_identity::path_identity(path),
                    identity,
                    "{checkpoint}: {path:?} identity"
                );
                assert_eq!(
                    fs::symlink_metadata(path)
                        .ok()
                        .map(|metadata| metadata.len()),
                    length,
                    "{checkpoint}: {path:?} length"
                );
                if let Some(bytes) = bytes {
                    assert_eq!(
                        fs::read(path).unwrap(),
                        bytes,
                        "{checkpoint}: {path:?} bytes"
                    );
                }
            }
        }
    }

    #[test]
    fn direct_session_cancellation_during_streaming_retains_partial_output() {
        let source_bytes = vec![0x5a; super::super::SPLIT_IO_BUFFER_SIZE + 1];
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(&source_bytes));
        let root = tempfile::tempdir().unwrap();
        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let session = OperationSession::new();
        let result = super::execute(
            direct_test_plan_with_failpoint(
                root.path(),
                &source_bytes,
                &trust,
                Some(SplitTestFailpoint::DirectCancelDuringStreaming),
            ),
            &session,
            None,
        );
        let bundle = root.path().join("destination/output.bundle");
        let segment = bundle.join("game.nsp/00");

        assert_eq!(result.state(), crate::JobState::Cancelled);
        assert_eq!(
            result.failure().map(|failure| failure.code()),
            Some(OperationFailureCode::Cancelled)
        );
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::VisibleIncomplete)
        );
        assert_eq!(
            result.split_receipt_commit_state(),
            Some(SplitReceiptCommitState::NotAttempted)
        );
        assert!(segment.is_file());
        assert_eq!(
            fs::metadata(&segment).unwrap().len(),
            super::super::SPLIT_IO_BUFFER_SIZE as u64
        );
        assert!(!bundle.join("game.nsp.nscb-split.json").exists());
        assert!(result.retained_storage_bytes().is_some());
        assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
    }

    #[test]
    fn direct_session_cancellation_is_accepted_before_receipt_admission() {
        let source_bytes = b"cancellation before receipt admission retains direct output";
        let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
        let cases = [
            (
                SplitTestFailpoint::DirectCancelAfterSegmentsSync,
                false,
                SplitPublicationState::VisibleIncomplete,
            ),
            (
                SplitTestFailpoint::DirectCancelAfterManifestSync,
                true,
                SplitPublicationState::VisibleIncomplete,
            ),
            (
                SplitTestFailpoint::DirectCancelAfterFinalizationSync,
                true,
                SplitPublicationState::CompleteUnreceipted,
            ),
            (
                SplitTestFailpoint::DirectCancelBeforeReceiptCommitAdmission,
                true,
                SplitPublicationState::CompleteUnreceipted,
            ),
            (
                SplitTestFailpoint::DirectCancelAfterReceiptLockAcquisition,
                true,
                SplitPublicationState::CompleteUnreceipted,
            ),
        ];

        for (failpoint, manifest_visible, publication_state) in cases {
            let root = tempfile::tempdir().unwrap();
            let trust = LocalSplitTrustStore::new(root.path().join("state"));
            let session = OperationSession::new();
            let result = super::execute(
                direct_test_plan_with_failpoint(root.path(), source_bytes, &trust, Some(failpoint)),
                &session,
                None,
            );
            let bundle = root.path().join("destination/output.bundle");

            assert_eq!(result.state(), crate::JobState::Cancelled, "{failpoint:?}");
            assert_eq!(
                result.failure().map(|failure| failure.code()),
                Some(OperationFailureCode::Cancelled),
                "{failpoint:?}: {result:?}"
            );
            assert_eq!(
                result.split_receipt_commit_state(),
                Some(SplitReceiptCommitState::NotAttempted),
                "{failpoint:?}"
            );
            assert_eq!(result.split_publication_state(), Some(publication_state));
            assert!(bundle.join("game.nsp/00").is_file());
            assert_eq!(
                bundle.join("game.nsp.nscb-split.json").is_file(),
                manifest_visible,
                "{failpoint:?}"
            );
            assert!(
                result
                    .artifacts()
                    .iter()
                    .any(|artifact| artifact.retained())
            );
            assert!(result.retained_storage_bytes().is_some());
            assert!(trust.lookup(&manifest_sha256).unwrap().is_none());
        }
    }

    #[test]
    fn production_execution_preserves_unfinished_and_untrusted_journal_artifacts() {
        #[derive(Clone, Copy, Debug)]
        enum JournalCase {
            Unfinished,
            Malformed,
            Unbound,
            IdentityMismatch,
            ModifiedSegment,
            SubstitutedSegment,
        }

        for case in [
            JournalCase::Unfinished,
            JournalCase::Malformed,
            JournalCase::Unbound,
            JournalCase::IdentityMismatch,
            JournalCase::ModifiedSegment,
            JournalCase::SubstitutedSegment,
        ] {
            let root = tempfile::tempdir().unwrap();
            let source_bytes = b"preserve recovery evidence from production execution";
            let manifest_sha256 = crate::Sha256Digest::digest(&direct_test_manifest(source_bytes));
            let trust = LocalSplitTrustStore::new(root.path().join("state"));
            let prior_output_root = root.path().join("prior-output");
            let prior_result = super::execute(
                direct_test_plan(&prior_output_root, source_bytes, &trust),
                &OperationSession::new(),
                None,
            );
            assert!(
                prior_result.failure().is_none(),
                "{case:?}: {prior_result:?}"
            );
            let prior_receipt = trust
                .lookup(&manifest_sha256)
                .unwrap()
                .expect("seed a previously active receipt");
            let destination_parent = root.path().join("destination");
            let bundle_path = destination_parent.join("output.bundle");
            let journal_path = direct_journal_path(&destination_parent);

            match case {
                JournalCase::Unfinished
                | JournalCase::Unbound
                | JournalCase::IdentityMismatch
                | JournalCase::ModifiedSegment
                | JournalCase::SubstitutedSegment => {
                    let failpoint = match case {
                        JournalCase::Unbound => {
                            SplitTestFailpoint::DirectInterruptionAfterUnboundJournalSync
                        }
                        JournalCase::ModifiedSegment | JournalCase::SubstitutedSegment => {
                            SplitTestFailpoint::DirectInterruptionAfterSegmentsSync
                        }
                        _ => SplitTestFailpoint::DirectInterruptionAfterJournalCreate,
                    };
                    let first = super::execute(
                        direct_test_plan_with_failpoint(
                            root.path(),
                            source_bytes,
                            &trust,
                            Some(failpoint),
                        ),
                        &OperationSession::new(),
                        None,
                    );
                    assert!(first.failure().is_some(), "{case:?}: {first:?}");
                    assert!(journal_path.exists());
                    if matches!(case, JournalCase::IdentityMismatch) {
                        let original = fs::read(&journal_path).unwrap();
                        let mut records = original
                            .split_inclusive(|byte| *byte == b'\n')
                            .map(<[u8]>::to_vec)
                            .collect::<Vec<_>>();
                        let last_record = records.last_mut().unwrap();
                        let record_bytes = last_record.strip_suffix(b"\n").unwrap_or(last_record);
                        let mut record: super::super::JournalRecord =
                            serde_json::from_slice(record_bytes).unwrap();
                        let identity = record.journal_identity.as_mut().unwrap();
                        let last = identity.pop().unwrap();
                        identity.push(if last == '0' { '1' } else { '0' });
                        *last_record = serde_json::to_vec(&record).unwrap();
                        last_record.push(b'\n');
                        let bytes = records.concat();
                        fs::write(&journal_path, bytes).unwrap();
                    }
                }
                JournalCase::Malformed => {
                    fs::create_dir_all(&destination_parent).unwrap();
                    fs::write(&journal_path, b"not a journal record\n").unwrap();
                }
            }

            let segment_path = bundle_path.join("game.nsp/00");
            let preserved_segment_path = bundle_path.join("game.nsp/original-00");
            match case {
                JournalCase::ModifiedSegment => {
                    let mut bytes = fs::read(&segment_path).unwrap();
                    assert!(!bytes.is_empty());
                    bytes[0] ^= 0x01;
                    fs::write(&segment_path, bytes).unwrap();
                }
                JournalCase::SubstitutedSegment => {
                    fs::rename(&segment_path, &preserved_segment_path).unwrap();
                    fs::write(&segment_path, b"replacement segment data").unwrap();
                }
                _ => {
                    fs::create_dir_all(bundle_path.join("game.nsp")).unwrap();
                    fs::write(&segment_path, b"partial segment data").unwrap();
                }
            }
            fs::write(bundle_path.join("owner.bin"), b"unrelated owner data").unwrap();

            let mut observed_paths = vec![
                journal_path.clone(),
                bundle_path.clone(),
                bundle_path.join("game.nsp"),
                segment_path.clone(),
                bundle_path.join("owner.bin"),
            ];
            if matches!(case, JournalCase::SubstitutedSegment) {
                observed_paths.push(preserved_segment_path);
            }
            let before = observed_paths
                .iter()
                .map(|path| {
                    (
                        path.clone(),
                        crate::file_identity::path_identity(path),
                        fs::symlink_metadata(path)
                            .ok()
                            .map(|metadata| metadata.len()),
                        path.is_file().then(|| fs::read(path).unwrap()),
                    )
                })
                .collect::<Vec<_>>();
            let session = OperationSession::new();
            let result = super::execute(
                direct_test_plan(root.path(), source_bytes, &trust),
                &session,
                None,
            );
            assert_eq!(
                result.failure().map(|failure| failure.code()),
                Some(OperationFailureCode::PublicationUncertain),
                "{case:?}: {result:?}"
            );
            assert_eq!(result.state(), crate::JobState::Failed);
            assert_eq!(result.outcome(), None);
            let receipt_after = trust
                .lookup(&manifest_sha256)
                .unwrap()
                .expect("recovery must preserve the pre-existing active receipt");
            assert_eq!(receipt_after, prior_receipt);
            for (path, identity, length, bytes) in before {
                assert_eq!(
                    crate::file_identity::path_identity(&path),
                    identity,
                    "{case:?} {path:?}"
                );
                assert_eq!(
                    fs::symlink_metadata(&path)
                        .ok()
                        .map(|metadata| metadata.len()),
                    length,
                    "{case:?} {path:?}"
                );
                if let Some(bytes) = bytes.as_ref() {
                    assert_eq!(
                        fs::read(&path).unwrap(),
                        bytes.as_slice(),
                        "{case:?} {path:?}"
                    );
                }
                let expected_path = fs::canonicalize(&path).unwrap();
                if matches!(
                    case,
                    JournalCase::ModifiedSegment | JournalCase::SubstitutedSegment
                ) {
                    let matching_artifacts = result
                        .artifacts()
                        .iter()
                        .filter(|artifact| artifact.path() == expected_path.as_path())
                        .count();
                    assert_eq!(
                        matching_artifacts, 1,
                        "{case:?} expected one retained record for {path:?}: {result:?}"
                    );
                }
                let artifact = result
                    .artifacts()
                    .iter()
                    .find(|artifact| artifact.path() == expected_path.as_path())
                    .or_else(|| {
                        path.strip_prefix(&bundle_path).ok().and_then(|_| {
                            let expected_bundle_path = fs::canonicalize(&bundle_path).unwrap();
                            result
                                .artifacts()
                                .iter()
                                .find(|artifact| artifact.path() == expected_bundle_path.as_path())
                        })
                    })
                    .unwrap_or_else(|| {
                        panic!("{case:?}: missing retained artifact {path:?}: {result:?}")
                    });
                assert!(artifact.retained(), "{case:?} {path:?}");
                let artifact_matches_path = artifact.path() == expected_path.as_path();
                if matches!(
                    case,
                    JournalCase::ModifiedSegment | JournalCase::SubstitutedSegment
                ) {
                    assert!(
                        artifact_matches_path,
                        "{case:?} {path:?} selected a bundle-level record instead of the entry"
                    );
                    let expected_identity = identity
                        .as_ref()
                        .unwrap_or_else(|| panic!("{case:?} {path:?} has no prior identity"));
                    let observed_identity = artifact
                        .path_device()
                        .zip(artifact.path_inode())
                        .unwrap_or_else(|| panic!("{case:?} {path:?} has no observed identity"));
                    assert_eq!(
                        observed_identity,
                        (expected_identity.device(), expected_identity.inode()),
                        "{case:?} {path:?}"
                    );
                }
                if !matches!(
                    case,
                    JournalCase::ModifiedSegment | JournalCase::SubstitutedSegment
                ) {
                    assert_eq!(
                        artifact.role(),
                        if path == journal_path && matches!(case, JournalCase::Unfinished) {
                            crate::operation::OperationArtifactRole::SplitTransactionJournal
                        } else {
                            crate::operation::OperationArtifactRole::UncertainEntry
                        },
                        "{case:?} {path:?}"
                    );
                }
                if artifact_matches_path && let Some(bytes) = bytes.as_ref() {
                    assert_eq!(
                        artifact
                            .path_length()
                            .or(artifact.length())
                            .or(artifact.recorded_length()),
                        Some(bytes.len() as u64),
                        "{case:?} {path:?}"
                    );
                }
            }
            assert_eq!(result.retained_storage_bytes(), None, "{case:?}");
            assert!(result.retained_storage_unknown(), "{case:?}");
        }
    }

    #[test]
    fn unrelated_malformed_journal_does_not_block_a_new_destination() {
        let root = tempfile::tempdir().unwrap();
        let source_bytes = b"new destination beside retained journal";
        let destination_parent = root.path().join("destination");
        fs::create_dir_all(&destination_parent).unwrap();
        let (_, unrelated_name) = super::direct_transaction_names(OsStr::new("unrelated.bundle"));
        let unrelated_journal = destination_parent.join(unrelated_name);
        let unrelated_bytes = b"unreadable journal for another bundle\n";
        fs::write(&unrelated_journal, unrelated_bytes).unwrap();

        let trust = LocalSplitTrustStore::new(root.path().join("state"));
        let result = super::execute(
            direct_test_plan(root.path(), source_bytes, &trust),
            &OperationSession::new(),
            None,
        );

        assert!(result.failure().is_none(), "{result:?}");
        assert_eq!(result.outcome(), Some(OperationOutcome::SplitCreated));
        assert_eq!(fs::read(&unrelated_journal).unwrap(), unrelated_bytes);
        assert!(
            root.path()
                .join("destination/output.bundle/game.nsp/00")
                .is_file()
        );
    }

    struct DirectTestTrustWriter {
        inner: LocalSplitTrustStore,
        session: OperationSession,
        bundle_path: PathBuf,
        expected_segment: Vec<u8>,
        expected_manifest: Vec<u8>,
        cancel_after_recovery_lookup: bool,
        cancel_at_receipt_commit: bool,
        mutate_segment_after_planning_lookup: AtomicBool,
        cancel_after_planning_lookup: AtomicBool,
        revoke_before_receipt_validation: AtomicBool,
        race_revocation_during_receipt_validation: AtomicBool,
        race_revocation_lock_path: std::sync::Mutex<Option<PathBuf>>,
        revocation_lock_was_contended: AtomicBool,
        fail_after_receipt_validation: AtomicBool,
        cancel_before_validation_callback: AtomicBool,
        replace_segment_after_recovery_lookup: AtomicBool,
        replacement_identity_changed: AtomicBool,
        recovery_lookup_observed_exact_output: AtomicBool,
        cancellation_attempted: AtomicBool,
        cancellation_accepted: AtomicBool,
        receipt_commit_attempts: AtomicUsize,
    }

    impl DirectTestTrustWriter {
        fn new(
            inner: LocalSplitTrustStore,
            session: OperationSession,
            bundle_path: PathBuf,
            expected_segment: &[u8],
            expected_manifest: Vec<u8>,
            cancel_after_recovery_lookup: bool,
            cancel_at_receipt_commit: bool,
        ) -> Self {
            Self {
                inner,
                session,
                bundle_path,
                expected_segment: expected_segment.to_vec(),
                expected_manifest,
                cancel_after_recovery_lookup,
                cancel_at_receipt_commit,
                mutate_segment_after_planning_lookup: AtomicBool::new(false),
                cancel_after_planning_lookup: AtomicBool::new(false),
                revoke_before_receipt_validation: AtomicBool::new(false),
                race_revocation_during_receipt_validation: AtomicBool::new(false),
                race_revocation_lock_path: std::sync::Mutex::new(None),
                revocation_lock_was_contended: AtomicBool::new(false),
                fail_after_receipt_validation: AtomicBool::new(false),
                cancel_before_validation_callback: AtomicBool::new(false),
                replace_segment_after_recovery_lookup: AtomicBool::new(false),
                replacement_identity_changed: AtomicBool::new(false),
                recovery_lookup_observed_exact_output: AtomicBool::new(false),
                cancellation_attempted: AtomicBool::new(false),
                cancellation_accepted: AtomicBool::new(false),
                receipt_commit_attempts: AtomicUsize::new(0),
            }
        }

        fn observe_exact_output(&self) {
            let manifest_matches = fs::read(self.bundle_path.join("game.nsp.nscb-split.json"))
                .is_ok_and(|bytes| bytes == self.expected_manifest);
            let segment_matches = fs::read(self.bundle_path.join("game.nsp/00"))
                .is_ok_and(|bytes| bytes == self.expected_segment);
            self.recovery_lookup_observed_exact_output
                .store(manifest_matches && segment_matches, Ordering::SeqCst);
        }

        fn request_cancellation(&self) {
            self.cancellation_attempted.store(true, Ordering::SeqCst);
            self.cancellation_accepted
                .store(self.session.cancel(), Ordering::SeqCst);
        }

        fn replace_segment_after_recovery_lookup(&self) {
            self.replace_segment_after_recovery_lookup
                .store(true, Ordering::SeqCst);
        }

        fn mutate_segment_after_planning_lookup(&self) {
            self.mutate_segment_after_planning_lookup
                .store(true, Ordering::SeqCst);
        }

        fn cancel_after_planning_lookup(&self) {
            self.cancel_after_planning_lookup
                .store(true, Ordering::SeqCst);
        }

        fn revoke_before_receipt_validation(&self) {
            self.revoke_before_receipt_validation
                .store(true, Ordering::SeqCst);
        }

        fn race_revocation_during_receipt_validation(&self, lock_path: PathBuf) {
            *self.race_revocation_lock_path.lock().unwrap() = Some(lock_path);
            self.race_revocation_during_receipt_validation
                .store(true, Ordering::SeqCst);
        }

        fn fail_after_receipt_validation(&self) {
            self.fail_after_receipt_validation
                .store(true, Ordering::SeqCst);
        }

        fn cancel_before_receipt_validation_callback(&self) {
            self.cancel_before_validation_callback
                .store(true, Ordering::SeqCst);
        }
    }

    impl SplitTrustStore for DirectTestTrustWriter {
        fn lookup(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<Option<SplitTrustReceipt>, SplitTrustStoreError> {
            self.inner.lookup(manifest_sha256)
        }
    }

    impl SplitTrustWriter for DirectTestTrustWriter {
        fn lookup_for_planning(
            &self,
            manifest_sha256: &crate::Sha256Digest,
            is_cancelled: &dyn Fn() -> bool,
        ) -> Result<Option<SplitTrustReceipt>, SplitTrustStoreError> {
            let receipt = self
                .inner
                .lookup_for_planning(manifest_sha256, is_cancelled)?;
            if self
                .mutate_segment_after_planning_lookup
                .swap(false, Ordering::SeqCst)
            {
                let mut changed = self.expected_segment.clone();
                let Some(first) = changed.first_mut() else {
                    return Err(SplitTrustStoreError::Unavailable);
                };
                *first ^= 0xff;
                fs::write(self.bundle_path.join("game.nsp/00"), changed)
                    .map_err(|_| SplitTrustStoreError::Unavailable)?;
            }
            if self
                .cancel_after_planning_lookup
                .swap(false, Ordering::SeqCst)
            {
                self.request_cancellation();
            }
            Ok(receipt)
        }

        fn lookup_for_recovery(
            &self,
            manifest_sha256: &crate::Sha256Digest,
            is_cancelled: &dyn Fn() -> bool,
        ) -> Result<Option<SplitTrustReceipt>, SplitTrustStoreError> {
            let receipt = self
                .inner
                .lookup_for_recovery(manifest_sha256, is_cancelled)?;
            self.observe_exact_output();
            if self
                .replace_segment_after_recovery_lookup
                .swap(false, Ordering::SeqCst)
            {
                let path = self.bundle_path.join("game.nsp/00");
                let original_identity = crate::file_identity::path_identity(&path)
                    .ok_or(SplitTrustStoreError::Unavailable)?;
                let replacement_path = path.with_file_name("00.replacement");
                fs::write(&replacement_path, &self.expected_segment)
                    .map_err(|_| SplitTrustStoreError::Unavailable)?;
                let replacement_identity = crate::file_identity::path_identity(&replacement_path)
                    .ok_or(SplitTrustStoreError::Unavailable)?;
                if original_identity == replacement_identity {
                    return Err(SplitTrustStoreError::Unavailable);
                }
                fs::remove_file(&path).map_err(|_| SplitTrustStoreError::Unavailable)?;
                fs::rename(&replacement_path, &path)
                    .map_err(|_| SplitTrustStoreError::Unavailable)?;
                if crate::file_identity::path_identity(&path) != Some(replacement_identity) {
                    return Err(SplitTrustStoreError::Unavailable);
                }
                self.replacement_identity_changed
                    .store(true, Ordering::SeqCst);
            }
            if self.cancel_after_recovery_lookup {
                self.request_cancellation();
            }
            Ok(receipt)
        }

        fn with_receipt_validation(
            &self,
            manifest_sha256: &crate::Sha256Digest,
            is_cancelled: &dyn Fn() -> bool,
            action: &mut crate::split_trust::SplitTrustReceiptValidationAction<'_>,
        ) -> Result<(), SplitTrustStoreError> {
            if self
                .revoke_before_receipt_validation
                .swap(false, Ordering::SeqCst)
            {
                let inner = self.inner.clone();
                let manifest_sha256 = *manifest_sha256;
                let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
                let revoker_barrier = barrier.clone();
                let revoker = std::thread::spawn(move || {
                    revoker_barrier.wait();
                    inner.revoke(&manifest_sha256)
                });
                barrier.wait();
                revoker
                    .join()
                    .map_err(|_| SplitTrustStoreError::Unavailable)??;
            }
            if self
                .cancel_before_validation_callback
                .swap(false, Ordering::SeqCst)
            {
                self.request_cancellation();
            }
            let result = if self
                .race_revocation_during_receipt_validation
                .swap(false, Ordering::SeqCst)
            {
                let lock_path = self
                    .race_revocation_lock_path
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or(SplitTrustStoreError::Unavailable)?;
                let inner = self.inner.clone();
                let callback_inner = inner.clone();
                let mut revoker = None;
                let revoker_slot = &mut revoker;
                let mut completion_receiver = None;
                let completion_receiver_slot = &mut completion_receiver;
                let lock_contention_observed = &self.revocation_lock_was_contended;
                let revoker_manifest_sha256 = *manifest_sha256;
                let mut race_action: Box<
                    crate::split_trust::SplitTrustReceiptValidationAction<'_>,
                > = Box::new(move |receipt, locked_view, serialized| {
                    let revoker_inner = callback_inner.clone();
                    let revoker_manifest_sha256 = revoker_manifest_sha256;
                    let (attempt_tx, attempt_rx) = std::sync::mpsc::sync_channel(0);
                    let (completion_tx, completion_rx) = std::sync::mpsc::channel();
                    *completion_receiver_slot = Some(completion_rx);
                    let revoker_lock_path = lock_path.clone();
                    *revoker_slot = Some(std::thread::spawn(move || {
                        let lock_probe = std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(revoker_lock_path)
                            .map_err(|_| SplitTrustStoreError::Unavailable)?;
                        match fs2::FileExt::try_lock_exclusive(&lock_probe) {
                            Ok(()) => {
                                let _ = fs2::FileExt::unlock(&lock_probe);
                                return Err(SplitTrustStoreError::Unavailable);
                            }
                            Err(error)
                                if error.kind() == std::io::ErrorKind::WouldBlock
                                    || (cfg!(windows) && error.raw_os_error() == Some(33)) => {}
                            Err(_) => return Err(SplitTrustStoreError::Unavailable),
                        }
                        attempt_tx
                            .send(())
                            .map_err(|_| SplitTrustStoreError::Unavailable)?;
                        revoker_inner.revoke(&revoker_manifest_sha256)?;
                        completion_tx
                            .send(())
                            .map_err(|_| SplitTrustStoreError::Unavailable)
                    }));
                    attempt_rx
                        .recv()
                        .map_err(|_| SplitTrustStoreError::Unavailable)?;
                    lock_contention_observed.store(true, Ordering::SeqCst);
                    let result = action(receipt, locked_view, serialized);
                    if completion_receiver_slot
                        .as_ref()
                        .is_some_and(|receiver| receiver.try_recv().is_ok())
                    {
                        return Err(SplitTrustStoreError::Unavailable);
                    }
                    result
                });
                let result =
                    inner.with_receipt_validation(manifest_sha256, is_cancelled, &mut *race_action);
                drop(race_action);
                if let Some(revoker) = revoker {
                    revoker
                        .join()
                        .map_err(|_| SplitTrustStoreError::Unavailable)??;
                }
                completion_receiver
                    .take()
                    .ok_or(SplitTrustStoreError::Unavailable)?
                    .recv()
                    .map_err(|_| SplitTrustStoreError::Unavailable)?;
                result
            } else {
                self.inner
                    .with_receipt_validation(manifest_sha256, is_cancelled, action)
            };
            if result.is_ok()
                && self
                    .fail_after_receipt_validation
                    .swap(false, Ordering::SeqCst)
            {
                Err(SplitTrustStoreError::Unavailable)
            } else {
                result
            }
        }

        fn issue(&self, receipt: SplitTrustReceipt) -> Result<(), SplitTrustStoreError> {
            self.inner.issue(receipt)
        }

        fn revoke(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<(), SplitTrustStoreError> {
            self.inner.revoke(manifest_sha256)
        }

        fn issue_with_commit_state(
            &self,
            receipt: SplitTrustReceipt,
            after_issue: &mut SplitTrustCommitAction<'_>,
        ) -> Result<(), SplitTrustStoreError> {
            self.receipt_commit_attempts.fetch_add(1, Ordering::SeqCst);
            if self.cancel_at_receipt_commit {
                self.request_cancellation();
            }
            self.inner.issue_with_commit_state(receipt, after_issue)
        }
    }

    struct RacingDirectTrustWriter {
        inner: LocalSplitTrustStore,
        barrier: std::sync::Arc<std::sync::Barrier>,
    }

    impl SplitTrustStore for RacingDirectTrustWriter {
        fn lookup(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<Option<SplitTrustReceipt>, SplitTrustStoreError> {
            self.inner.lookup(manifest_sha256)
        }
    }

    impl SplitTrustWriter for RacingDirectTrustWriter {
        fn lookup_for_recovery(
            &self,
            manifest_sha256: &crate::Sha256Digest,
            is_cancelled: &dyn Fn() -> bool,
        ) -> Result<Option<SplitTrustReceipt>, SplitTrustStoreError> {
            let receipt = self
                .inner
                .lookup_for_recovery(manifest_sha256, is_cancelled)?;
            self.barrier.wait();
            Ok(receipt)
        }

        fn with_receipt_validation(
            &self,
            manifest_sha256: &crate::Sha256Digest,
            is_cancelled: &dyn Fn() -> bool,
            action: &mut crate::split_trust::SplitTrustReceiptValidationAction<'_>,
        ) -> Result<(), SplitTrustStoreError> {
            self.inner
                .with_receipt_validation(manifest_sha256, is_cancelled, action)
        }

        fn issue(&self, receipt: SplitTrustReceipt) -> Result<(), SplitTrustStoreError> {
            self.inner.issue(receipt)
        }

        fn revoke(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<(), SplitTrustStoreError> {
            self.inner.revoke(manifest_sha256)
        }

        fn issue_with_commit_state(
            &self,
            receipt: SplitTrustReceipt,
            after_issue: &mut crate::split_trust::SplitTrustCommitAction<'_>,
        ) -> Result<(), SplitTrustStoreError> {
            self.inner.issue_with_commit_state(receipt, after_issue)
        }
    }

    struct UnserializedDirectTrustWriter {
        inner: LocalSplitTrustStore,
        issue_calls: AtomicUsize,
    }

    struct StaleEvidenceRejectingTrustWriter {
        inner: LocalSplitTrustStore,
        issue_calls: AtomicUsize,
    }

    struct SerializedStaleEvidenceRejectingTrustWriter {
        inner: LocalSplitTrustStore,
        issue_calls: AtomicUsize,
    }

    struct SerializedStaleEvidenceUnavailableLookupWriter {
        inner: LocalSplitTrustStore,
        issue_calls: AtomicUsize,
    }

    impl SplitTrustStore for StaleEvidenceRejectingTrustWriter {
        fn lookup(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<Option<SplitTrustReceipt>, SplitTrustStoreError> {
            self.inner.lookup(manifest_sha256)
        }
    }

    impl SplitTrustWriter for StaleEvidenceRejectingTrustWriter {
        fn issue(&self, _receipt: SplitTrustReceipt) -> Result<(), SplitTrustStoreError> {
            self.issue_calls.fetch_add(1, Ordering::SeqCst);
            Err(SplitTrustStoreError::StaleEvidence)
        }

        fn revoke(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<(), SplitTrustStoreError> {
            self.inner.revoke(manifest_sha256)
        }
    }

    impl SplitTrustStore for SerializedStaleEvidenceRejectingTrustWriter {
        fn lookup(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<Option<SplitTrustReceipt>, SplitTrustStoreError> {
            self.inner.lookup(manifest_sha256)
        }
    }

    impl SplitTrustWriter for SerializedStaleEvidenceRejectingTrustWriter {
        fn issue(&self, _receipt: SplitTrustReceipt) -> Result<(), SplitTrustStoreError> {
            self.issue_calls.fetch_add(1, Ordering::SeqCst);
            Err(SplitTrustStoreError::StaleEvidence)
        }

        fn revoke(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<(), SplitTrustStoreError> {
            self.inner.revoke(manifest_sha256)
        }

        fn with_receipt_validation(
            &self,
            manifest_sha256: &crate::Sha256Digest,
            is_cancelled: &dyn Fn() -> bool,
            action: &mut crate::split_trust::SplitTrustReceiptValidationAction<'_>,
        ) -> Result<(), SplitTrustStoreError> {
            self.inner
                .with_receipt_validation(manifest_sha256, is_cancelled, action)
        }

        fn issue_with_commit_state(
            &self,
            receipt: SplitTrustReceipt,
            after_issue: &mut crate::split_trust::SplitTrustCommitAction<'_>,
        ) -> Result<(), SplitTrustStoreError> {
            self.issue_calls.fetch_add(1, Ordering::SeqCst);
            let manifest_sha256 = *receipt.manifest_sha256();
            self.inner.with_receipt_validation(
                &manifest_sha256,
                &|| false,
                &mut |receipt_state, locked_store, serialized| {
                    after_issue(
                        Err(SplitTrustStoreError::StaleEvidence),
                        receipt_state,
                        locked_store,
                        serialized,
                    )
                },
            )
        }
    }

    impl SplitTrustStore for SerializedStaleEvidenceUnavailableLookupWriter {
        fn lookup(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<Option<SplitTrustReceipt>, SplitTrustStoreError> {
            self.inner.lookup(manifest_sha256)
        }
    }

    impl SplitTrustWriter for SerializedStaleEvidenceUnavailableLookupWriter {
        fn issue(&self, _receipt: SplitTrustReceipt) -> Result<(), SplitTrustStoreError> {
            self.issue_calls.fetch_add(1, Ordering::SeqCst);
            Err(SplitTrustStoreError::StaleEvidence)
        }

        fn revoke(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<(), SplitTrustStoreError> {
            self.inner.revoke(manifest_sha256)
        }

        fn with_receipt_validation(
            &self,
            manifest_sha256: &crate::Sha256Digest,
            is_cancelled: &dyn Fn() -> bool,
            action: &mut crate::split_trust::SplitTrustReceiptValidationAction<'_>,
        ) -> Result<(), SplitTrustStoreError> {
            self.inner
                .with_receipt_validation(manifest_sha256, is_cancelled, action)
        }

        fn issue_with_commit_state(
            &self,
            receipt: SplitTrustReceipt,
            after_issue: &mut crate::split_trust::SplitTrustCommitAction<'_>,
        ) -> Result<(), SplitTrustStoreError> {
            self.issue_calls.fetch_add(1, Ordering::SeqCst);
            let manifest_sha256 = *receipt.manifest_sha256();
            self.inner.with_receipt_validation(
                &manifest_sha256,
                &|| false,
                &mut |_, locked_store, serialized| {
                    after_issue(
                        Err(SplitTrustStoreError::StaleEvidence),
                        Err(SplitTrustStoreError::Unavailable),
                        locked_store,
                        serialized,
                    )
                },
            )
        }
    }

    impl UnserializedDirectTrustWriter {
        fn new(inner: LocalSplitTrustStore) -> Self {
            Self {
                inner,
                issue_calls: AtomicUsize::new(0),
            }
        }
    }

    impl SplitTrustStore for UnserializedDirectTrustWriter {
        fn lookup(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<Option<SplitTrustReceipt>, SplitTrustStoreError> {
            self.inner.lookup(manifest_sha256)
        }
    }

    impl SplitTrustWriter for UnserializedDirectTrustWriter {
        fn issue(&self, receipt: SplitTrustReceipt) -> Result<(), SplitTrustStoreError> {
            self.issue_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.issue(receipt)
        }

        fn revoke(
            &self,
            manifest_sha256: &crate::Sha256Digest,
        ) -> Result<(), SplitTrustStoreError> {
            self.inner.revoke(manifest_sha256)
        }
    }

    fn direct_test_plan<'a>(
        root: &Path,
        source_bytes: &[u8],
        trust_store: &'a dyn SplitTrustWriter,
    ) -> SplitPlan<'a> {
        direct_test_plan_with_failpoint(root, source_bytes, trust_store, None)
    }

    fn direct_test_plan_with_failpoint<'a>(
        root: &Path,
        source_bytes: &[u8],
        trust_store: &'a dyn SplitTrustWriter,
        test_failpoint: Option<SplitTestFailpoint>,
    ) -> SplitPlan<'a> {
        let source_parent_path = root.join("source");
        let destination_parent_path = root.join("destination");
        fs::create_dir_all(&source_parent_path).unwrap();
        fs::create_dir_all(&destination_parent_path).unwrap();
        let source_parent_path = source_parent_path.canonicalize().unwrap();
        let destination_parent_path = destination_parent_path.canonicalize().unwrap();
        let source_name = OsStr::new("game.nsp").to_os_string();
        let source_path = source_parent_path.join(&source_name);
        fs::write(&source_path, source_bytes).unwrap();

        let source_parent = super::open_plan_directory(&source_parent_path).unwrap();
        let source_file =
            super::open_source_for_plan(&source_parent, &source_parent_path, &source_name).unwrap();
        let source_identity = handle_identity(&source_file).unwrap();
        let source_parent_identity = handle_identity(&source_parent).unwrap();
        let source_snapshot =
            file_snapshot(&source_file.metadata().unwrap(), Some(source_identity));
        let source_sha256 = crate::Sha256Digest::digest(source_bytes);
        let destination_parent = super::open_plan_directory(&destination_parent_path).unwrap();
        let destination_parent_identity = handle_identity(&destination_parent).unwrap();
        let bundle_directory = destination_parent_path.join("output.bundle");
        let canonical_directory = bundle_directory.join(&source_name);
        let manifest_path = bundle_directory.join("game.nsp.nscb-split.json");

        SplitPlan {
            snapshot: SplitPlanSnapshot {
                kind: "split_plan",
                nscb_version: env!("CARGO_PKG_VERSION"),
                layout: crate::split_manifest::SplitLayout::Canonical,
                source: PlannedSource::new(
                    source_path,
                    source_identity.fingerprint(),
                    source_bytes.len() as u64,
                    source_sha256,
                ),
                bundle_directory,
                canonical_directory,
                manifest_path,
                segment_size_bytes: super::super::DEFAULT_SEGMENT_SIZE_BYTES,
                segment_lengths: vec![source_bytes.len() as u64],
                segment_names: Vec::new(),
                conflict_policy: ConflictPolicy::Fail,
                destination_baseline: SplitBundleBaseline::Absent,
            },
            state: SplitPlanState {
                source_file,
                source_parent,
                source_parent_path,
                source_parent_identity,
                source_name,
                source_identity,
                source_snapshot,
                source_sha256,
                destination_parent,
                destination_parent_identity,
                destination_name: OsStr::new("output.bundle").to_os_string(),
                destination_identity: None,
                already_up_to_date: false,
                skipped: false,
                trust_store,
                publication_kind: SplitPublicationKind::Fat32Provisional,
                fat32_mount_identity: Some(Fat32MountIdentity {
                    directory: destination_parent_identity,
                    filesystem_identity: destination_parent_identity.device(),
                }),
                direct_journal_name: None,
                test_failpoint,
            },
        }
    }

    fn direct_test_manifest(source_bytes: &[u8]) -> Vec<u8> {
        let source_sha256 = crate::Sha256Digest::digest(source_bytes);
        super::encode_manifest(
            source_bytes.len() as u64,
            source_sha256,
            &[super::SplitManifestSegment {
                index: 0,
                name: "00".to_owned(),
                size: source_bytes.len() as u64,
                sha256: source_sha256,
            }],
        )
        .unwrap()
    }

    fn seed_active_receipt(
        trust: &LocalSplitTrustStore,
        source_bytes: &[u8],
        manifest_bytes: &[u8],
    ) -> crate::Sha256Digest {
        let manifest_sha256 = crate::Sha256Digest::digest(manifest_bytes);
        trust
            .issue(SplitTrustReceipt::new(
                manifest_sha256,
                source_bytes.len() as u64,
                crate::Sha256Digest::digest(source_bytes),
            ))
            .unwrap();
        manifest_sha256
    }

    fn direct_journal_path(destination_parent: &Path) -> PathBuf {
        let (_, journal_name) = super::direct_transaction_names(OsStr::new("output.bundle"));
        destination_parent.join(journal_name)
    }

    fn expected_direct_retained_bytes(
        destination_parent: &Path,
        source_bytes: &[u8],
        manifest_bytes: &[u8],
        segment_present: bool,
        manifest_present: bool,
    ) -> u64 {
        let journal_bytes = fs::metadata(direct_journal_path(destination_parent))
            .unwrap()
            .len();
        journal_bytes
            + if segment_present {
                source_bytes.len() as u64
            } else {
                0
            }
            + if manifest_present {
                manifest_bytes.len() as u64
            } else {
                0
            }
    }

    #[test]
    fn linux_fat32_requires_native_magic_valid_geometry_and_more_than_fat16_clusters() {
        assert_eq!(
            classify_linux_fat32(0x4d44, 4096, 65_525),
            LinuxFat32Evidence::Supported
        );
        assert_eq!(
            classify_linux_fat32(0x4d44, 4096, 65_524),
            LinuxFat32Evidence::AmbiguousClusterCount
        );
        assert_eq!(
            classify_linux_fat32(0x0000_ef53, 4096, 2_093_057),
            LinuxFat32Evidence::Unsupported
        );
        assert_eq!(
            classify_linux_fat32(0x4d44, 0, 2_093_057),
            LinuxFat32Evidence::Unsupported
        );
    }

    #[test]
    fn direct_mount_child_identity_rejects_a_replaced_directory_path() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("reserved");
        let moved_path = root.path().join("reserved-original");
        fs::create_dir(&path).unwrap();
        let held = super::open_plan_directory(&path).unwrap();
        let identity = handle_identity(&held).unwrap();
        let mount = Fat32MountIdentity {
            directory: identity,
            filesystem_identity: identity.device(),
        };

        assert_eq!(mount.verify_child(&held, &path), Ok(()));
        fs::rename(&path, &moved_path).unwrap();
        fs::create_dir(&path).unwrap();

        assert_eq!(
            mount.verify_child(&held, &path),
            Err(OperationFailureCode::DestinationChanged)
        );
    }

    #[test]
    fn occupied_direct_destination_preserves_split_conflict_policy() {
        use super::classify_existing_destination;
        use crate::operation::ConflictPolicy;

        assert_eq!(
            classify_existing_destination(ConflictPolicy::Fail, true, false),
            Ok(OperationOutcome::AlreadyUpToDate)
        );
        assert_eq!(
            classify_existing_destination(ConflictPolicy::Skip, false, true),
            Ok(OperationOutcome::Skipped)
        );
        assert_eq!(
            classify_existing_destination(ConflictPolicy::Skip, false, false),
            Err(OperationFailureCode::DestinationConflict)
        );
        assert_eq!(
            classify_existing_destination(ConflictPolicy::Fail, false, true),
            Err(OperationFailureCode::DestinationConflict)
        );
        assert_eq!(
            classify_existing_destination(ConflictPolicy::Replace, false, true),
            Err(OperationFailureCode::SplitReplacementUnsupported)
        );
    }

    #[test]
    fn artifact_inventory_marks_only_missing_or_changed_entries_uncertain() {
        use super::artifact_inventory_is_uncertain;
        use crate::split_operation::{ArtifactState, JournalArtifact};

        let planned = JournalArtifact {
            relative_path_hex: vec!["66696c65".to_owned()],
            parent_identity: "0000000000000007:0000000000000001".to_owned(),
            kind: crate::split_operation::ArtifactKind::RegularFile,
            state: ArtifactState::Planned,
        };
        let created = JournalArtifact {
            state: ArtifactState::Created(crate::split_operation::ArtifactEvidence {
                identity: "0000000000000007:0000000000000002".to_owned(),
                mode: 0,
                link_count: None,
                length: Some(5),
                sha256: None,
                change_seconds: None,
                change_nanoseconds: None,
            }),
            ..planned.clone()
        };

        assert!(!artifact_inventory_is_uncertain(
            &planned,
            None,
            false,
            Some(true)
        ));
        assert!(artifact_inventory_is_uncertain(
            &planned,
            None,
            true,
            Some(true)
        ));
        assert!(artifact_inventory_is_uncertain(
            &created,
            None,
            false,
            Some(true)
        ));
        assert!(artifact_inventory_is_uncertain(
            &created,
            Some(false),
            true,
            Some(true)
        ));
        assert!(!artifact_inventory_is_uncertain(
            &created,
            Some(true),
            true,
            Some(true)
        ));
        assert!(artifact_inventory_is_uncertain(&planned, None, false, None));
    }

    #[test]
    fn unjournaled_directory_entries_are_retained_as_uncertain_artifacts() {
        use super::append_unexpected_children;
        use crate::operation::OperationArtifactRole;
        use std::collections::HashSet;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("00"), b"known member").unwrap();
        std::fs::write(root.path().join("extra.bin"), b"unrecorded bytes").unwrap();
        let directory = super::open_plan_directory(root.path()).unwrap();
        let identity = handle_identity(&directory).unwrap();
        let expected_names = HashSet::from([std::ffi::OsString::from("00")]);
        let mut artifacts = Vec::new();
        let mut next_artifact_id = 2;

        let unknown = append_unexpected_children(
            &directory,
            root.path(),
            identity,
            Some(1),
            &expected_names,
            &mut artifacts,
            &mut next_artifact_id,
        );

        assert!(unknown);
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].role(), OperationArtifactRole::UncertainEntry);
        assert_eq!(artifacts[0].path(), root.path().join("extra.bin"));
        assert!(artifacts[0].retained());
        assert_eq!(artifacts[0].length(), None);
        assert_eq!(
            artifacts[0].path_length(),
            Some(b"unrecorded bytes".len() as u64)
        );
    }

    #[test]
    fn partial_journal_path_keeps_observed_size_without_claiming_identity() {
        use super::append_uncertain_path_artifact;
        use crate::operation::OperationArtifactRole;

        let root = tempfile::tempdir().unwrap();
        let journal = root.path().join("partial.journal");
        std::fs::write(&journal, b"partial journal").unwrap();
        let parent = super::open_plan_directory(root.path()).unwrap();
        let parent_identity = handle_identity(&parent).unwrap();
        let mut artifacts = Vec::new();

        let (retained, identity, is_directory) = append_uncertain_path_artifact(
            &mut artifacts,
            0,
            None,
            OsStr::new("partial.journal"),
            root.path(),
            parent_identity,
            journal.clone(),
        );

        assert!(retained);
        assert_eq!(identity, crate::file_identity::path_identity(&journal));
        assert!(!is_directory);
        assert_eq!(artifacts[0].role(), OperationArtifactRole::UncertainEntry);
        assert_eq!(artifacts[0].path(), journal);
        assert!(artifacts[0].retained());
        assert_eq!(artifacts[0].length(), None);
        assert_eq!(
            artifacts[0].path_length(),
            Some(b"partial journal".len() as u64)
        );
    }

    #[test]
    fn destination_lock_serializes_the_same_output_name() {
        let root = tempfile::tempdir().unwrap();
        let parent = super::open_plan_directory(root.path()).unwrap();
        let parent_identity = handle_identity(&parent).unwrap();
        let session = OperationSession::new();
        let first = acquire_direct_destination_lock(
            &parent,
            parent_identity,
            root.path(),
            OsStr::new("reserved.bundle"),
            &session,
        )
        .unwrap();

        assert_eq!(
            acquire_direct_destination_lock(
                &parent,
                parent_identity,
                root.path(),
                OsStr::new("reserved.bundle"),
                &session,
            )
            .err(),
            Some(OperationFailureCode::DestinationBusy)
        );

        drop(first);
        assert!(
            acquire_direct_destination_lock(
                &parent,
                parent_identity,
                root.path(),
                OsStr::new("reserved.bundle"),
                &session,
            )
            .is_ok()
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_file_handle_reports_one_link_for_a_new_fat_file() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("00");
        let file = File::create(&path).unwrap();

        assert_eq!(super::link_count(&file), Some(1));
    }

    #[cfg(windows)]
    #[test]
    fn direct_directory_sync_uses_a_writable_handle_for_each_namespace_level() {
        let root = tempfile::tempdir().unwrap();
        let parent = super::open_plan_directory(root.path()).unwrap();
        super::sync_directory(&parent, root.path()).unwrap();

        let child_path = root.path().join("reserved.bundle");
        let child =
            super::create_directory_exclusive(&parent, root.path(), OsStr::new("reserved.bundle"))
                .unwrap();
        super::sync_directory(&child, &child_path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn direct_created_segment_handle_can_flush_written_bytes() {
        use std::io::Write;

        let root = tempfile::tempdir().unwrap();
        let parent = super::open_plan_directory(root.path()).unwrap();
        let mut segment =
            super::create_file_exclusive(&parent, root.path(), OsStr::new("00")).unwrap();
        segment.write_all(b"segment bytes").unwrap();
        segment.sync_all().unwrap();
    }

    #[test]
    fn retained_provisional_output_is_not_reported_as_cleanup_incomplete() {
        let identity = FileIdentity::from_parts(7, 19);
        let output = SplitOutputPaths {
            bundle_directory: PathBuf::from("output.bundle"),
            canonical_directory: PathBuf::from("output.bundle/game.nsp"),
            manifest_path: PathBuf::from("output.bundle/game.nsp.nscb-split.json"),
            layout: crate::split_manifest::SplitLayout::Canonical,
            recovery_bundle_directory: None,
        };
        let artifact = crate::operation::OperationArtifact::from_split_inventory(
            SplitArtifactInventoryRecord {
                artifact_id: 1,
                parent_artifact_id: None,
                relative_name: PathBuf::from("output.bundle"),
                parent_identity: Some(FileIdentity::from_parts(7, 1)),
                parent_identity_matches: Some(true),
                role: crate::operation::OperationArtifactRole::ProvisionalDestination,
                path: output.bundle_directory.clone(),
                identity: Some(identity),
                length: None,
                sha256: None,
                recorded_length: None,
                recorded_sha256: None,
                path_identity_matches: Some(true),
                path_identity: Some(identity),
                path_length: None,
                retained: true,
            },
        );
        let failure = DirectFailure {
            code: OperationFailureCode::Cancelled,
            receipt_state: SplitReceiptCommitState::NotAttempted,
            publication_state: SplitPublicationState::VisibleIncomplete,
            receipt_attribution: SplitReceiptAttribution::NotAttempted,
            archive_attribute_status: None,
            journal_created: true,
        };

        let result = direct_failure_result(
            failure,
            vec![
                OperationMilestone::Planned,
                OperationMilestone::Executing,
                OperationMilestone::ProvisionalOutputVisible,
            ],
            output,
            vec![artifact],
            true,
        );

        assert_eq!(
            result.failure().unwrap().code(),
            OperationFailureCode::Cancelled
        );
        assert!(result.cleanup_warning().is_none());
        assert!(
            !result
                .milestones()
                .contains(&OperationMilestone::CleanupIncomplete)
        );
        assert!(result.artifacts()[0].retained());
        assert_eq!(
            result.split_publication_state(),
            Some(SplitPublicationState::VisibleIncomplete)
        );
    }

    #[test]
    fn retained_storage_counts_provisional_payload_and_its_journal_once() {
        let failure = DirectFailure {
            code: OperationFailureCode::Cancelled,
            receipt_state: SplitReceiptCommitState::NotAttempted,
            publication_state: SplitPublicationState::VisibleIncomplete,
            receipt_attribution: SplitReceiptAttribution::NotAttempted,
            archive_attribute_status: None,
            journal_created: true,
        };
        let artifacts = vec![
            inventory_artifact(
                crate::operation::OperationArtifactRole::StagedOutput,
                "output.bundle/game.nsp/00",
                20,
                Some(5),
            ),
            inventory_artifact(
                crate::operation::OperationArtifactRole::SplitTransactionJournal,
                ".nscb-split-direct.journal",
                21,
                Some(3),
            ),
        ];
        let output = SplitOutputPaths {
            bundle_directory: PathBuf::from("output.bundle"),
            canonical_directory: PathBuf::from("output.bundle/game.nsp"),
            manifest_path: PathBuf::from("output.bundle/game.nsp.nscb-split.json"),
            layout: crate::split_manifest::SplitLayout::Canonical,
            recovery_bundle_directory: None,
        };

        let result = direct_failure_result(
            failure,
            vec![OperationMilestone::Planned],
            output,
            artifacts,
            false,
        );

        assert_eq!(result.retained_storage_bytes(), Some(8));
    }

    #[test]
    fn retained_storage_excludes_qualified_output_but_counts_its_journal() {
        let artifacts = vec![
            inventory_artifact(
                crate::operation::OperationArtifactRole::PublishedDestination,
                "output.bundle/game.nsp/00",
                20,
                Some(5),
            ),
            inventory_artifact(
                crate::operation::OperationArtifactRole::SplitTransactionJournal,
                ".nscb-split-direct.journal",
                21,
                Some(3),
            ),
        ];
        let output = SplitOutputPaths {
            bundle_directory: PathBuf::from("output.bundle"),
            canonical_directory: PathBuf::from("output.bundle/game.nsp"),
            manifest_path: PathBuf::from("output.bundle/game.nsp.nscb-split.json"),
            layout: crate::split_manifest::SplitLayout::Canonical,
            recovery_bundle_directory: None,
        };

        let result = OperationResult::split_success(
            OperationOutcome::SplitCreated,
            vec![OperationMilestone::Validated],
            output,
            SplitReceiptCommitState::ConfirmedCommitted,
            false,
            false,
            artifacts,
        );

        assert_eq!(result.retained_storage_bytes(), Some(3));
    }

    fn inventory_artifact(
        role: crate::operation::OperationArtifactRole,
        path: &str,
        object_id: u64,
        length: Option<u64>,
    ) -> crate::operation::OperationArtifact {
        let identity = FileIdentity::from_parts(7, object_id);
        crate::operation::OperationArtifact::from_split_inventory(SplitArtifactInventoryRecord {
            artifact_id: object_id,
            parent_artifact_id: None,
            relative_name: PathBuf::from(path),
            parent_identity: Some(FileIdentity::from_parts(7, 1)),
            parent_identity_matches: Some(true),
            role,
            path: PathBuf::from(path),
            identity: Some(identity),
            length,
            sha256: None,
            recorded_length: length,
            recorded_sha256: None,
            path_identity_matches: Some(true),
            path_identity: Some(identity),
            path_length: length,
            retained: true,
        })
    }
}
