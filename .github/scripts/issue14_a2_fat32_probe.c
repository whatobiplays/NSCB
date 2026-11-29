#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/magic.h>
#include <linux/msdos_fs.h>
#include <linux/stat.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef STATX_MNT_ID_UNIQUE
#error "The probe requires headers that define STATX_MNT_ID_UNIQUE"
#endif

#define FAT16_CONSERVATIVE_CUTOFF ((uint64_t)MAX_FAT16)
#define PROBE_MANIFEST "game.nsp.nscb-split.json"

/*
 * This probe checks Linux FAT mount identity and the filesystem operations
 * used by the qualification protocol. It writes only to the disposable
 * volume passed on the command line. Its marker file is not an NSCB manifest.
 */

struct mount_snapshot {
    long filesystem_type;
    long block_size;
    uint64_t blocks;
    dev_t device;
    ino_t inode;
    uint64_t mount_id;
};

static void fail(const char *message)
{
    fprintf(stderr, "FAIL: %s\n", message);
    exit(EXIT_FAILURE);
}

static void fail_errno(const char *operation)
{
    fprintf(stderr, "FAIL: %s: %s\n", operation, strerror(errno));
    exit(EXIT_FAILURE);
}

static void write_all(int fd, const void *data, size_t length)
{
    const unsigned char *cursor = data;
    size_t written = 0;

    while (written < length) {
        ssize_t count = write(fd, cursor + written, length - written);
        if (count < 0) {
            if (errno == EINTR)
                continue;
            fail_errno("write");
        }
        if (count == 0)
            fail("write returned zero before all bytes were written");
        written += (size_t)count;
    }
}

static void read_exact_file(int dirfd, const char *name,
                            const void *expected, size_t expected_length)
{
    unsigned char actual[128];
    int fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        fail_errno("openat for read-back");

    struct stat status;
    if (fstat(fd, &status) < 0)
        fail_errno("fstat for read-back");
    if (status.st_size != (off_t)expected_length)
        fail("read-back size differs from the source bytes");
    if (expected_length > sizeof(actual))
        fail("probe fixture is larger than its read-back buffer");

    size_t received = 0;
    while (received < expected_length) {
        ssize_t count = read(fd, actual + received, expected_length - received);
        if (count < 0) {
            if (errno == EINTR)
                continue;
            fail_errno("read-back");
        }
        if (count == 0)
            fail("read-back ended before the expected bytes");
        received += (size_t)count;
    }
    if (memcmp(actual, expected, expected_length) != 0)
        fail("read-back bytes differ from the source fixture");
    if (close(fd) < 0)
        fail_errno("close after read-back");
}

static void expect_manifest_absent(int dirfd, const char *location)
{
    struct stat status;
    errno = 0;
    if (fstatat(dirfd, PROBE_MANIFEST, &status, AT_SYMLINK_NOFOLLOW) == 0) {
        fprintf(stderr, "FAIL: manifest marker exists in %s\n", location);
        exit(EXIT_FAILURE);
    }
    if (errno != ENOENT)
        fail_errno("check manifest marker absence");
}

/*
 * Bind filesystem and mount identity to an already-open directory descriptor.
 * A caller must compare this snapshot with a newly opened destination path
 * before trusting that path after a possible mount change.
 */
static struct mount_snapshot snapshot_fd(int fd, const char *label)
{
    struct statfs filesystem;
    struct stat status;
    struct statx extended;

    if (fstatfs(fd, &filesystem) < 0)
        fail_errno("fstatfs on directory descriptor");
    if (fstat(fd, &status) < 0)
        fail_errno("fstat on directory descriptor");
    memset(&extended, 0, sizeof(extended));
    if (statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID_UNIQUE, &extended) < 0)
        fail_errno("statx STATX_MNT_ID_UNIQUE on directory descriptor");
    if ((extended.stx_mask & STATX_MNT_ID_UNIQUE) == 0)
        fail("statx did not return a mount ID");

    struct mount_snapshot snapshot = {
        .filesystem_type = filesystem.f_type,
        .block_size = filesystem.f_bsize,
        .blocks = (uint64_t)filesystem.f_blocks,
        .device = status.st_dev,
        .inode = status.st_ino,
        .mount_id = extended.stx_mnt_id,
    };
    printf("%s: magic=0x%lx blocks=%" PRIu64
           " block_size=%ld device=%u:%u inode=%" PRIu64
           " mount_id=%" PRIu64 "\n",
           label, (unsigned long)snapshot.filesystem_type, snapshot.blocks,
           snapshot.block_size, major(snapshot.device), minor(snapshot.device),
           (uint64_t)snapshot.inode, snapshot.mount_id);
    return snapshot;
}

static int open_directory(const char *path)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        fail_errno("open destination directory");
    return fd;
}

static bool same_directory_and_mount(const struct mount_snapshot *left,
                                     const struct mount_snapshot *right)
{
    return left->mount_id == right->mount_id && left->device == right->device &&
           left->inode == right->inode;
}

static struct mount_snapshot require_fat_snapshot(int fd, const char *label)
{
    struct mount_snapshot snapshot = snapshot_fd(fd, label);
    if (snapshot.filesystem_type != MSDOS_SUPER_MAGIC)
        fail("descriptor is not on a Linux FAT filesystem");
    if (snapshot.block_size <= 0)
        fail("filesystem reported an invalid block size");
    return snapshot;
}

static void classify(const char *path, const char *expected, const char *label)
{
    int fd = open_directory(path);
    struct mount_snapshot snapshot = require_fat_snapshot(fd, label);

    if (strcmp(expected, "high") == 0) {
        if (snapshot.blocks <= FAT16_CONSERVATIVE_CUTOFF)
            fail("expected a cluster count above the conservative FAT16 cutoff");
        printf("classification=positive-fat32-evidence cutoff=%llu\n",
               (unsigned long long)FAT16_CONSERVATIVE_CUTOFF);
    } else if (strcmp(expected, "ambiguous") == 0) {
        if (snapshot.blocks > FAT16_CONSERVATIVE_CUTOFF)
            fail("expected a cluster count in the ambiguous low range");
        printf("classification=ambiguous-low-cluster-count cutoff=%llu\n",
               (unsigned long long)FAT16_CONSERVATIVE_CUTOFF);
    } else {
        fail("classification must be high or ambiguous");
    }

    if (close(fd) < 0)
        fail_errno("close classified directory");
}

static void expect_collision_preserves_data(int rootfd)
{
    static const char sentinel_name[] = "nscb-a2-existing.bundle";
    static const char alias_name[] = "NSCB-A2-EXISTING.BUNDLE";
    static const char sentinel_file[] = "owner-data";
    static const char sentinel_bytes[] = "preserve-this-fixture";

    if (mkdirat(rootfd, sentinel_name, 0700) < 0)
        fail_errno("mkdirat existing-data sentinel");
    int sentinel_fd = openat(rootfd, sentinel_name,
                             O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (sentinel_fd < 0)
        fail_errno("open existing-data sentinel");
    int data_fd = openat(sentinel_fd, sentinel_file,
                         O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                         0600);
    if (data_fd < 0)
        fail_errno("create existing-data sentinel file");
    write_all(data_fd, sentinel_bytes, sizeof(sentinel_bytes) - 1);
    if (fsync(data_fd) < 0)
        fail_errno("fsync existing-data sentinel");
    if (close(data_fd) < 0)
        fail_errno("close existing-data sentinel");

    errno = 0;
    if (mkdirat(rootfd, alias_name, 0700) == 0)
        fail("case-folded alias unexpectedly created a second directory");
    if (errno != EEXIST)
        fail_errno("exclusive reservation did not report EEXIST");

    struct stat original;
    struct stat alias;
    if (fstatat(rootfd, sentinel_name, &original, AT_SYMLINK_NOFOLLOW) < 0)
        fail_errno("stat existing-data sentinel");
    if (fstatat(rootfd, alias_name, &alias, AT_SYMLINK_NOFOLLOW) < 0)
        fail_errno("stat case-folded alias");
    if (original.st_dev != alias.st_dev || original.st_ino != alias.st_ino)
        fail("case-folded alias did not resolve to the reserved directory");
    read_exact_file(sentinel_fd, sentinel_file, sentinel_bytes,
                    sizeof(sentinel_bytes) - 1);
    printf("exclusive-collision=EEXIST alias=case-folded same_inode=yes "
           "sentinel=preserved\n");

    if (close(sentinel_fd) < 0)
        fail_errno("close existing-data directory");
}

static void create_and_verify_segment(int innerfd, const char *name,
                                      const unsigned char *source,
                                      size_t source_length)
{
    int fd = openat(innerfd, name,
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                    0600);
    if (fd < 0)
        fail_errno("exclusive segment creation");
    write_all(fd, source, source_length);
    if (fsync(fd) < 0)
        fail_errno("fsync segment");
    if (close(fd) < 0)
        fail_errno("close segment");

    errno = 0;
    int duplicate = openat(innerfd, name,
                           O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
                               O_NOFOLLOW,
                           0600);
    if (duplicate >= 0)
        fail("duplicate segment creation unexpectedly succeeded");
    if (errno != EEXIST)
        fail_errno("duplicate segment creation did not report EEXIST");

    read_exact_file(innerfd, name, source, source_length);
}

static void coordination_lock_probe(int rootfd,
                                    const struct mount_snapshot *expected);

static void reservation_protocol(const char *path)
{
    static const unsigned char segment_zero[] = {
        0x4e, 0x53, 0x43, 0x42, 0x2d, 0x41, 0x32, 0x00, 0xff, 0x10
    };
    static const unsigned char segment_one[] = {
        0x73, 0x6f, 0x75, 0x72, 0x63, 0x65, 0x2d, 0x62, 0x79, 0x74, 0x65, 0x73
    };
    static const char marker[] =
        "{\"qualification_probe\":\"not-an-nscb-manifest\"}\n";

    int rootfd = open_directory(path);
    struct mount_snapshot before = require_fat_snapshot(rootfd, "reservation-root");
    if (before.blocks <= FAT16_CONSERVATIVE_CUTOFF)
        fail("reservation fixture lacks the high-cluster FAT32 evidence");

    coordination_lock_probe(rootfd, &before);
    expect_collision_preserves_data(rootfd);

    char outer_name[80];
    int length = snprintf(outer_name, sizeof(outer_name),
                          "nscb-a2-%ld.bundle", (long)getpid());
    if (length < 0 || (size_t)length >= sizeof(outer_name))
        fail("could not form a bounded reservation name");
    if (mkdirat(rootfd, outer_name, 0700) < 0)
        fail_errno("exclusive outer bundle reservation");
    int outerfd = openat(rootfd, outer_name,
                         O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (outerfd < 0)
        fail_errno("open reserved outer bundle");
    printf("state=outer-reserved path=%s visible=yes\n", outer_name);

    if (mkdirat(outerfd, "game.nsp", 0700) < 0)
        fail_errno("create inner Split directory");
    int innerfd = openat(outerfd, "game.nsp",
                         O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (innerfd < 0)
        fail_errno("open inner Split directory");
    printf("state=inner-created consumer-directory-visible=yes\n");

    create_and_verify_segment(innerfd, "00", segment_zero,
                              sizeof(segment_zero));
    create_and_verify_segment(innerfd, "01", segment_one,
                              sizeof(segment_one));
    if (fsync(innerfd) < 0)
        fail_errno("fsync Split directory after segments");
    printf("state=segments-validated source-byte-comparison=exact "
           "manifest=absent\n");

    expect_manifest_absent(outerfd, "outer bundle before manifest installation");
    expect_manifest_absent(innerfd, "inner Split directory before manifest installation");

    int manifest_fd = openat(outerfd, PROBE_MANIFEST,
                             O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
                                 O_NOFOLLOW,
                             0600);
    if (manifest_fd < 0)
        fail_errno("create manifest marker last");
    write_all(manifest_fd, marker, sizeof(marker) - 1);
    if (fsync(manifest_fd) < 0)
        fail_errno("fsync manifest marker");
    if (close(manifest_fd) < 0)
        fail_errno("close manifest marker");
    read_exact_file(outerfd, PROBE_MANIFEST, marker, sizeof(marker) - 1);
    expect_manifest_absent(innerfd, "inner Split directory after manifest installation");
    if (fsync(outerfd) < 0)
        fail_errno("fsync outer bundle directory after manifest");
    if (fsync(rootfd) < 0)
        fail_errno("fsync destination directory");
    if (syncfs(rootfd) < 0)
        fail_errno("syncfs destination filesystem");
    printf("state=manifest-installed-last location=outer exact-readback=yes "
           "marker=probe-only sync=passed "
           "receipt=not-issued\n");

    int reopened_root = open_directory(path);
    struct mount_snapshot after = require_fat_snapshot(reopened_root,
                                                       "reservation-path-recheck");
    if (!same_directory_and_mount(&before, &after))
        fail("destination mount identity changed during reservation");

    if (close(reopened_root) < 0 || close(innerfd) < 0 ||
        close(outerfd) < 0 || close(rootfd) < 0)
        fail_errno("close reservation descriptors");
}

static void invalid_descriptor_errors(void)
{
    struct statfs filesystem;
    errno = 0;
    if (fstatfs(-1, &filesystem) == 0 || errno != EBADF)
        fail("fstatfs on an invalid descriptor did not fail with EBADF");

    struct statx extended;
    memset(&extended, 0, sizeof(extended));
    errno = 0;
    if (statx(-1, "", AT_EMPTY_PATH, STATX_MNT_ID_UNIQUE, &extended) == 0 ||
        errno != EBADF)
        fail("statx on an invalid descriptor did not fail with EBADF");
    printf("invalid-descriptor=fstatfs:EBADF statx:EBADF fail-closed=yes\n");
    printf("kernel-limits=MAX_FAT12:%u MAX_FAT16:%u conservative-positive-cutoff:>%u\n",
           (unsigned int)MAX_FAT12, (unsigned int)MAX_FAT16,
           (unsigned int)MAX_FAT16);
}

static bool path_exists(const char *path)
{
    return access(path, F_OK) == 0;
}

static void wait_for_file(const char *path)
{
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = 100000000};
    for (unsigned int attempt = 0; attempt < 300; ++attempt) {
        if (path_exists(path))
            return;
        nanosleep(&pause, NULL);
    }
    fail("timed out waiting for the mount replacement signal");
}

static void replacement_watch(const char *path, const char *ready_path,
                              const char *release_path)
{
    int fd = open_directory(path);
    struct mount_snapshot before = require_fat_snapshot(fd, "held-descriptor");
    if (before.blocks <= FAT16_CONSERVATIVE_CUTOFF)
        fail("replacement test did not start on the high-cluster fixture");

    int ready_fd = open(ready_path,
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                        0600);
    if (ready_fd < 0)
        fail_errno("create replacement-ready signal");
    write_all(ready_fd, "ready\n", 6);
    if (close(ready_fd) < 0)
        fail_errno("close replacement-ready signal");
    wait_for_file(release_path);

    struct mount_snapshot held_after = require_fat_snapshot(fd,
                                                            "held-descriptor-after-replacement");
    int current_fd = open_directory(path);
    struct mount_snapshot current = require_fat_snapshot(current_fd,
                                                          "reopened-path-after-replacement");
    if (!same_directory_and_mount(&before, &held_after))
        fail("held descriptor changed identity after lazy unmount");
    if (same_directory_and_mount(&before, &current))
        fail("reopened path still names the original mount");
    if (current.blocks > FAT16_CONSERVATIVE_CUTOFF)
        fail("replacement path did not resolve to the low-cluster fixture");
    printf("replacement=detected held_descriptor=old_mount reopened_path=new_mount "
           "qualification=must-fail-closed\n");

    if (close(current_fd) < 0 || close(fd) < 0)
        fail_errno("close mount replacement descriptors");
}

static void usage(const char *program)
{
    fprintf(stderr,
            "usage:\n"
            "  %s classify PATH high|ambiguous LABEL\n"
            "  %s reservation PATH\n"
            "  %s replacement-watch PATH READY RELEASE\n"
            "  %s errors\n",
            program, program, program, program);
    exit(EXIT_FAILURE);
}

static bool wait_for_successful_child(pid_t child)
{
    int status;
    pid_t waited;

    do {
        waited = waitpid(child, &status, 0);
    } while (waited == -1 && errno == EINTR);
    return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool run_lock_child(int rootfd, int held_lock_fd, const char *name,
                           bool expect_block, const struct stat *expected_identity)
{
    pid_t child = fork();
    if (child == -1) {
        return false;
    }
    if (child == 0) {
        int fd;
        int saved_errno;
        struct stat child_identity;

        /* fork shares this open file description; reopen only after closing it. */
        if (close(held_lock_fd) == -1) {
            _exit(26);
        }
        fd = openat(rootfd, name, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (fd == -1) {
            _exit(20);
        }
        if (fstat(fd, &child_identity) == -1 ||
            child_identity.st_dev != expected_identity->st_dev ||
            child_identity.st_ino != expected_identity->st_ino) {
            close(fd);
            _exit(25);
        }
        if (close(rootfd) == -1) {
            close(fd);
            _exit(27);
        }
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            if (expect_block) {
                flock(fd, LOCK_UN);
                close(fd);
                _exit(21);
            }
            if (flock(fd, LOCK_UN) == -1) {
                close(fd);
                _exit(22);
            }
            if (close(fd) == -1) {
                _exit(24);
            }
            _exit(0);
        }
        saved_errno = errno;
        if (close(fd) == -1) {
            _exit(24);
        }
        if (expect_block && (saved_errno == EWOULDBLOCK || saved_errno == EAGAIN)) {
            _exit(0);
        }
        _exit(23);
    }
    return wait_for_successful_child(child);
}

/*
 * Test an exclusive flock through the validated fixture descriptor. Keeping
 * that descriptor open avoids writing through a replacement path. The unique
 * lock file remains in the disposable fixture for inspection.
 */
static void coordination_lock_probe(int rootfd,
                                    const struct mount_snapshot *expected)
{
    char lock_name[128];
    struct timespec now;
    struct mount_snapshot before = require_fat_snapshot(rootfd,
                                                        "coordination-root");
    struct mount_snapshot after;
    struct stat held_identity;
    struct stat final_identity;
    struct stat lock_identity;
    struct stat lock_path_identity;
    struct sigaction child_action;
    int name_length;
    int lockfd;

    if (!same_directory_and_mount(expected, &before) ||
        before.blocks <= FAT16_CONSERVATIVE_CUTOFF) {
        fail("coordination descriptor is not the validated high-cluster fixture");
    }
    memset(&child_action, 0, sizeof(child_action));
    child_action.sa_handler = SIG_DFL;
    if (sigemptyset(&child_action.sa_mask) == -1 ||
        sigaction(SIGCHLD, &child_action, NULL) == -1) {
        fail_errno("prepare coordination child reaping");
    }
    if (clock_gettime(CLOCK_REALTIME, &now) == -1) {
        fail_errno("clock_gettime coordination lock name");
    }
    name_length = snprintf(lock_name, sizeof(lock_name),
                           "nscb-a2-coordination-%ld-%ld-%ld.lock",
                           (long)getpid(), (long)now.tv_sec, now.tv_nsec);
    if (name_length < 0) {
        fail("format coordination lock name failed");
    }
    if (name_length >= (int)sizeof(lock_name)) {
        fail("coordination lock name exceeds its buffer");
    }
    if (fstat(rootfd, &held_identity) == -1) {
        fail_errno("identify coordination fixture descriptor");
    }
    lockfd = openat(rootfd, lock_name,
                    O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lockfd == -1) {
        fail_errno("create exclusive coordination lock file");
    }
    if (fstat(lockfd, &lock_identity) == -1) {
        fail_errno("identify regular coordination lock file");
    }
    if (!S_ISREG(lock_identity.st_mode)) {
        fail("coordination lock path is not a regular file");
    }
    if (fsync(lockfd) == -1 || fsync(rootfd) == -1) {
        fail_errno("synchronize coordination lock file and directory");
    }
    if (flock(lockfd, LOCK_EX | LOCK_NB) == -1) {
        fail_errno("acquire parent coordination lock");
    }
    if (!run_lock_child(rootfd, lockfd, lock_name, true, &lock_identity)) {
        fail("independent process did not report lock contention while held");
    }
    if (flock(lockfd, LOCK_UN) == -1) {
        fail_errno("release parent coordination lock");
    }
    if (!run_lock_child(rootfd, lockfd, lock_name, false, &lock_identity)) {
        fail("independent process could not acquire the released coordination lock");
    }
    if (fsync(lockfd) == -1 || fsync(rootfd) == -1) {
        fail_errno("synchronize coordination lock completion");
    }
    if (fstat(rootfd, &final_identity) == -1) {
        fail_errno("recheck coordination fixture descriptor identity");
    }
    if (held_identity.st_dev != final_identity.st_dev ||
        held_identity.st_ino != final_identity.st_ino) {
        fail("coordination fixture descriptor identity changed during the probe");
    }
    after = require_fat_snapshot(rootfd, "coordination-root-after");
    if (!same_directory_and_mount(&before, &after)) {
        fail("coordination fixture mount identity changed during the probe");
    }
    if (fstatat(rootfd, lock_name, &lock_path_identity, AT_SYMLINK_NOFOLLOW) == -1) {
        fail_errno("recheck coordination lock path");
    }
    if (lock_path_identity.st_dev != lock_identity.st_dev ||
        lock_path_identity.st_ino != lock_identity.st_ino) {
        fail("coordination lock path identity changed during the probe");
    }
    if (close(lockfd) == -1) {
        fail_errno("close coordination lock file");
    }
    printf("coordination-lock=pass while-held=blocked after-release=acquired file=%s\n",
           lock_name);
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "classify") == 0) {
        classify(argv[2], argv[3], argv[4]);
        return EXIT_SUCCESS;
    }
    if (argc == 3 && strcmp(argv[1], "reservation") == 0) {
        reservation_protocol(argv[2]);
        return EXIT_SUCCESS;
    }
    if (argc == 5 && strcmp(argv[1], "replacement-watch") == 0) {
        replacement_watch(argv[2], argv[3], argv[4]);
        return EXIT_SUCCESS;
    }
    if (argc == 2 && strcmp(argv[1], "errors") == 0) {
        invalid_descriptor_errors();
        return EXIT_SUCCESS;
    }
    usage(argv[0]);
}
