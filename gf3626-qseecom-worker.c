/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Derived from Phonewave. Copyright (c) 2026 Phonewave contributors.
 * See LICENSES/Phonewave-MIT.txt for the upstream project notice. */
/* Native UFW1/UFF1 worker for the Goodix GF3626ZS1 (Milan-F) capacitive
 * fingerprint sensor on Qualcomm SM7150 QSEECOM (Xiaomi Redmi K30 4G / phoenix).
 *
 * Transport port of phonewave's gf3626/gf3626-worker.c from Microtrust Beanpod
 * (/dev/tee0) to /dev/qseecom_app + gfpho.mdt/.b00..b07:
 *   - Controls power, reset, and IRQ via /dev/tee_fp (goodix,gf3626, TLMM 57/58/63).
 *   - Loads signed gfpho TA via QCOM_QSEECOM_IOC_LOAD (requires SZ_16M pool).
 *   - Sends commands via QCOM_QSEECOM_IOC_SEND_DATA with libgf_ca.so 0x80/0x40
 *     framing and 0x4ffa0 IRQ buffer (requires QCOM_QSEECOM_MAX_SEND_BUF >= 512 KiB).
 *   - Runs strictly sandboxed QSEECOM listeners 0x0a (plain FS, 20 KiB) and
 *     0x7000 (GPFS, 504 KiB) backed only by GF_STORE_ROOT (never writes /persist,
 *     never registers or touches RPMB 0x2000).
 *   - Skips gf_upload_models() (phoenix libgf_hal.so has no ASP/mistouch weights).
 *   - Uses Denial's root Gatekeeper broker (goodix-authorization.h) for enrollment.
 *
 * Build prerequisites (aarch64 target with sysroot):
 *   - Linux UAPI headers providing <linux/qcom_qseecom.h> (MAX_SEND_BUF >= 512 KiB)
 *     and <linux/tee_fp.h>.
 *   - Qualcomm minkipc headers (fs_msg.h, gpfs_msg.h) at pinned commit
 *     6ab4aedfbbacd366f0e064c1c72b09ad54b31761 (see phonewave goodix/build.py).
 *   - phonewave/services/fingerprint/goodix/goodix-authorization.h.
 *   Example:
 *     aarch64-linux-gnu-gcc -O2 -Wall -Wextra -pthread \
 *       -I. -I<linux-uapi> -I<minkipc-inc> -I<phonewave>/services/fingerprint/goodix \
 *       -o gf3626-qseecom-worker gf3626-qseecom-worker.c
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/qcom_qseecom.h>
#include <linux/tee_fp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#undef MSGV
#undef MSGD
#include "fs_msg.h"
#include "gpfs_msg.h"

#define GOODIX_NATIVE_GROUP	941003u

static volatile sig_atomic_t worker_stopping;

#include "goodix-authorization.h"
#include "gf3626-qseecom-packets.h"

#define GF_QSEECOM_DEVICE	"/dev/qseecom_app"
#define GF_FP_DEVICE		"/dev/tee_fp"
#define GF_DEFAULT_TA_DIR	"/run/stock-firmware/non-hlos/image"
#define GF_STORE_ROOT		"/var/lib/phonewave-fingerprint/goodix"
#define GF_RUNTIME		"/run/phonewave-fingerprint"
#define GF_SOCKET		GF_RUNTIME "/worker.sock"

#define GF_TA_TEMPLATE_ROOT	"/data/vendor/goodix/"
#define GF_TA_PERSIST_VER	"/persist/data/fingerprint_version"
#define GF_STORE_LIMIT		(4u * 1024u * 1024u)
#define GF_STORE_FILES		64u
#define GF_OPEN_SLOTS		8u

#define GF_LST_FS_ID		0x0au
#define GF_LST_FS_SIZE		(20u * 1024u)
#define GF_LST_GPFS_ID		0x7000u
#define GF_LST_GPFS_SIZE	(504u * 1024u)
#define GF_NUM_LISTENERS	2u
#define GF_NUM_TA_SEGS		8u

struct gf_store {
	int dir_fd;
	int files[GF_OPEN_SLOTS];
	bool writable[GF_OPEN_SLOTS];
	int last_errno;
	pthread_mutex_t lock;
};

struct gf_listener {
	struct gf_store *store;
	uint32_t id;
	uint32_t size;
	int fd;
	pthread_t thread;
	bool started;
	bool read_only;
};

struct gf_ctx {
	int app_fd;
	int fp_fd;
	int ctrl_fd;
	uint32_t app_id;
	uint32_t seq;
	bool ta_loaded;
	uint8_t *irq_buf;
	uint8_t *side_buf;
	size_t side_cap;
	bool powered;
	bool initialized;
	bool broken;
	bool resident;
	bool read_only;
	const char *ta_dir;
	const char *store_dir;
	struct gf_store store;
	struct gf_listener listeners[GF_NUM_LISTENERS];
	FILE *records;
};

static int64_t monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
		return 0;
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void resident_notify(const char *msg)
{
	const char *path = getenv("NOTIFY_SOCKET");
	struct sockaddr_un addr = { .sun_family = AF_UNIX };

	if (!path || !*path || strlen(path) >= sizeof(addr.sun_path))
		return;
	size_t len = strlen(path);
	memcpy(addr.sun_path, path, len + 1);
	if (path[0] == '@')
		addr.sun_path[0] = '\0';
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd >= 0) {
		sendto(fd, msg, strlen(msg), MSG_NOSIGNAL,
		       (const struct sockaddr *)&addr,
		       (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len + 1));
		close(fd);
	}
}

static void on_signal(int sig)
{
	(void)sig;
	worker_stopping = 1;
}

static void on_wake(int sig)
{
	(void)sig;
}

static int emit_line(struct gf_ctx *g, const char *line)
{
	return fprintf(g->records, "%s\n", line) < 0 || fflush(g->records) ? -EPIPE : 0;
}

/* ---------- Sandboxed QSEECOM 0x0a (FS) and 0x7000 (GPFS) listeners ---------- */

static int gf_store_sanitize(const char *path, char name[80])
{
	if (!memchr(path, 0, TZ_CM_MAX_NAME_LEN)) {
		errno = EINVAL;
		return -1;
	}
	/* Never touch real /persist; redirect fingerprint_version to private store. */
	if (!strcmp(path, GF_TA_PERSIST_VER)) {
		snprintf(name, 80, "fingerprint_version");
		return 0;
	}
	size_t pfx = strlen(GF_TA_TEMPLATE_ROOT);
	if (strncmp(path, GF_TA_TEMPLATE_ROOT, pfx)) {
		errno = EACCES;
		return -1;
	}
	const char *base = path + pfx;
	size_t len = strlen(base);
	if (!len || len >= 64 || base[0] == '.') {
		errno = EACCES;
		return -1;
	}
	for (size_t i = 0; i < len; i++) {
		char c = base[i];
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
			errno = EACCES;
			return -1;
		}
	}
	snprintf(name, 80, "%s", base);
	return 0;
}

static void gf_store_log(uint32_t lid, uint32_t cmd, const char *path)
{
	fprintf(stderr, "gf3626-storage lst=%#x cmd=%#x path=\"", lid, cmd);
	for (size_t i = 0; i < TZ_CM_MAX_NAME_LEN && path[i]; i++) {
		unsigned char c = (unsigned char)path[i];
		if (c >= 32 && c < 127 && c != '"' && c != '\\')
			fputc(c, stderr);
		else
			fprintf(stderr, "\\x%02x", c);
	}
	fputs("\"\n", stderr);
}

static int gf_store_check_fd(int fd, struct stat *st)
{
	if (fstat(fd, st))
		return -1;
	if (!S_ISREG(st->st_mode) || st->st_uid != 0 || st->st_nlink != 1 ||
	    (st->st_mode & 077) || st->st_size < 0 ||
	    (uint64_t)st->st_size > GF_STORE_LIMIT) {
		errno = EACCES;
		return -1;
	}
	return 0;
}

static int gf_store_count(struct gf_store *s)
{
	int d = openat(s->dir_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (d < 0)
		return -1;
	DIR *dir = fdopendir(d);
	if (!dir) {
		close(d);
		return -1;
	}
	int n = 0;
	struct dirent *de;
	while ((de = readdir(dir))) {
		if (strcmp(de->d_name, ".") && strcmp(de->d_name, ".."))
			n++;
	}
	closedir(dir);
	return n;
}

static int gf_store_openat(struct gf_store *s, const char *path, int flags, bool ro)
{
	char name[80];
	if (gf_store_sanitize(path, name) < 0)
		return -1;
	if (s->dir_fd < 0) {
		errno = ENOENT;
		return -1;
	}
	bool want_write = (flags & O_ACCMODE) != O_RDONLY;
	if (ro && (want_write || (flags & (O_CREAT | O_TRUNC)))) {
		errno = EROFS;
		return -1;
	}
	int fd = openat(s->dir_fd, name,
			(flags & (O_ACCMODE | O_TRUNC | O_APPEND)) |
			O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0 && errno == ENOENT && (flags & O_CREAT) && !ro) {
		int cnt = gf_store_count(s);
		if (cnt < 0)
			return -1;
		if ((unsigned)cnt >= GF_STORE_FILES) {
			errno = ENOSPC;
			return -1;
		}
		fd = openat(s->dir_fd, name,
			    (flags & (O_ACCMODE | O_TRUNC | O_APPEND)) |
			    O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
			    0600);
	}
	if (fd >= 0) {
		struct stat st;
		if (gf_store_check_fd(fd, &st) < 0) {
			int e = errno;
			close(fd);
			errno = e;
			return -1;
		}
	}
	return fd;
}

static int gf_store_slot_fd(struct gf_store *s, int handle)
{
	int idx = handle - 100;
	if (idx < 0 || idx >= (int)GF_OPEN_SLOTS || s->files[idx] < 0) {
		errno = EBADF;
		return -1;
	}
	return s->files[idx];
}

static void gf_fill_stat(tz_stat_t *o, const struct stat *st)
{
	memset(o, 0, sizeof(*o));
	o->st_dev = st->st_dev;
	o->st_ino = st->st_ino;
	o->st_mode = st->st_mode;
	o->st_nlink = st->st_nlink;
	o->st_size = st->st_size;
	o->st_blksize = st->st_blksize;
	o->st_blocks = st->st_blocks;
}

static int gf_handle_fs(struct gf_listener *l, uint8_t *mem, size_t size)
{
	struct gf_store *s = l->store;
	if (size < FILE_SERVICE_BUF_LEN)
		return -EINVAL;
	uint8_t req[FILE_SERVICE_BUF_LEN];
	memcpy(req, mem, sizeof(req));
	uint32_t cmd;
	memcpy(&cmd, req, 4);
	memset(mem, 0, size);
	memcpy(mem, &cmd, 4);

	int ret = -1;
	size_t result_off = 4;
	errno = EACCES;

	pthread_mutex_lock(&s->lock);
	switch (cmd) {
	case TZ_FS_MSG_CMD_FILE_OPEN: {
		const tz_file_open_req_t *r = (const void *)req;
		gf_store_log(l->id, cmd, r->pathname);
		if ((r->flags & ~(O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND | O_EXCL)) ||
		    (r->flags & O_ACCMODE) == O_ACCMODE) {
			errno = EINVAL;
			break;
		}
		int slot = -1;
		for (int i = 0; i < (int)GF_OPEN_SLOTS; i++) {
			if (s->files[i] < 0) {
				slot = i;
				break;
			}
		}
		if (slot < 0) {
			errno = EMFILE;
			break;
		}
		int fd = gf_store_openat(s, r->pathname, r->flags, l->read_only);
		if (fd >= 0) {
			s->files[slot] = fd;
			s->writable[slot] = (r->flags & O_ACCMODE) != O_RDONLY;
			ret = slot + 100;
		}
		break;
	}
	case TZ_FS_MSG_CMD_FILE_CLOSE: {
		const tz_file_close_req_t *r = (const void *)req;
		int fd = gf_store_slot_fd(s, r->fd);
		if (fd < 0)
			break;
		ret = s->writable[r->fd - 100] ? fsync(fd) : 0;
		int e = errno;
		if (close(fd) && !ret) {
			ret = -1;
			e = errno;
		}
		s->files[r->fd - 100] = -1;
		s->writable[r->fd - 100] = false;
		errno = e;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_LSEEK: {
		const tz_file_lseek_req_t *r = (const void *)req;
		int fd = gf_store_slot_fd(s, r->fildes);
		if (fd < 0)
			break;
		if (r->whence != SEEK_SET && r->whence != SEEK_CUR && r->whence != SEEK_END) {
			errno = EINVAL;
			break;
		}
		off_t pos = lseek(fd, r->offset, r->whence);
		if (pos < 0)
			break;
		if ((uint64_t)pos > GF_STORE_LIMIT) {
			errno = EINVAL;
			break;
		}
		ret = (int)pos;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_READ: {
		const tz_file_read_req_t *r = (const void *)req;
		tz_file_read_rsp_t *o = (void *)mem;
		result_off = offsetof(tz_file_read_rsp_t, ret);
		int fd = gf_store_slot_fd(s, r->fd);
		if (fd < 0)
			break;
		if (r->count > sizeof(o->buf)) {
			errno = EINVAL;
			break;
		}
		do {
			ret = (int)read(fd, o->buf, r->count);
		} while (ret < 0 && errno == EINTR);
		break;
	}
	case TZ_FS_MSG_CMD_FILE_WRITE: {
		const tz_file_write_req_t *r = (const void *)req;
		int fd = gf_store_slot_fd(s, r->fd);
		if (fd < 0)
			break;
		if (l->read_only || !s->writable[r->fd - 100]) {
			errno = EROFS;
			break;
		}
		off_t pos = lseek(fd, 0, SEEK_CUR);
		if (pos < 0)
			break;
		if (r->count > sizeof(r->buf) ||
		    (uint64_t)pos + r->count > GF_STORE_LIMIT) {
			errno = EFBIG;
			break;
		}
		do {
			ret = (int)write(fd, r->buf, r->count);
		} while (ret < 0 && errno == EINTR);
		break;
	}
	case TZ_FS_MSG_CMD_FILE_SYNC: {
		const tz_file_sync_req_t *r = (const void *)req;
		int fd = gf_store_slot_fd(s, r->fd);
		if (fd >= 0)
			ret = fsync(fd);
		break;
	}
	case TZ_FS_MSG_CMD_FILE_FSTAT: {
		const tz_file_fstat_req_t *r = (const void *)req;
		tz_file_fstat_rsp_t *o = (void *)mem;
		result_off = offsetof(tz_file_fstat_rsp_t, ret);
		int fd = gf_store_slot_fd(s, r->filedes);
		struct stat st;
		if (fd >= 0 && !(ret = gf_store_check_fd(fd, &st)))
			gf_fill_stat(&o->buf, &st);
		break;
	}
	case TZ_FS_MSG_CMD_FILE_LSTAT: {
		const tz_file_lstat_req_t *r = (const void *)req;
		tz_file_lstat_rsp_t *o = (void *)mem;
		result_off = offsetof(tz_file_lstat_rsp_t, ret);
		gf_store_log(l->id, cmd, r->path);
		int fd = gf_store_openat(s, r->path, O_RDONLY, true);
		struct stat st;
		if (fd >= 0) {
			ret = gf_store_check_fd(fd, &st);
			if (!ret)
				gf_fill_stat(&o->buf, &st);
			int e = errno;
			close(fd);
			errno = e;
		}
		break;
	}
	case TZ_FS_MSG_CMD_FILE_REMOVE:
	case TZ_FS_MSG_CMD_FILE_UNLINK: {
		const tz_file_unlink_req_t *r = (const void *)req;
		gf_store_log(l->id, cmd, r->pathname);
		char name[80];
		if (l->read_only) {
			errno = EROFS;
			break;
		}
		if (gf_store_sanitize(r->pathname, name) == 0 && s->dir_fd >= 0) {
			ret = unlinkat(s->dir_fd, name, 0);
			if (!ret)
				ret = fsync(s->dir_fd);
		}
		break;
	}
	case TZ_FS_MSG_CMD_FILE_RENAME: {
		const tz_file_rename_req_t *r = (const void *)req;
		gf_store_log(l->id, cmd, r->oldfilename);
		char a[80], b[80];
		if (l->read_only) {
			errno = EROFS;
			break;
		}
		if (gf_store_sanitize(r->oldfilename, a) == 0 &&
		    gf_store_sanitize(r->newfilename, b) == 0 &&
		    s->dir_fd >= 0) {
			ret = renameat(s->dir_fd, a, s->dir_fd, b);
			if (!ret)
				ret = fsync(s->dir_fd);
		}
		break;
	}
	case TZ_FS_MSG_CMD_FILE_MKDIR: {
		const tz_file_mkdir_req_t *r = (const void *)req;
		gf_store_log(l->id, cmd, r->pathname);
		size_t n = strlen(GF_TA_TEMPLATE_ROOT);
		if (!strncmp(r->pathname, GF_TA_TEMPLATE_ROOT, n - 1) &&
		    (!r->pathname[n - 1] || (r->pathname[n - 1] == '/' && !r->pathname[n])))
			ret = 0;
		else
			errno = EACCES;
		break;
	}
	case TZ_FS_MSG_CMD_FILE_GET_ERRNO:
		ret = s->last_errno;
		break;
	default:
		fprintf(stderr, "gf3626-storage: unsupported FS cmd=%#x\n", cmd);
		errno = ENOSYS;
		break;
	}
	if (ret < 0)
		s->last_errno = errno;
	pthread_mutex_unlock(&s->lock);

	memcpy(mem + result_off, &ret, 4);
	explicit_bzero(req, sizeof(req));
	return 0;
}

static int gf_handle_gpfs(struct gf_listener *l, uint8_t *mem, size_t size)
{
	struct gf_store *s = l->store;
	uint32_t cmd;
	memcpy(&cmd, mem, 4);
	if (cmd == TZ_GPFS_MSG_CMD_GPFS_VERSION) {
		memset(mem, 0, size);
		tz_gpfile_version_rsp_t *o = (void *)mem;
		o->cmd_id = cmd;
		o->version = 2;
		return 0;
	}
	if (cmd > 11 || size < sizeof(tz_gpfile_write_req_t))
		return -EINVAL;

	uint8_t *req = malloc(size);
	if (!req)
		return -ENOMEM;
	memcpy(req, mem, size);
	memset(mem, 0, size);
	memcpy(mem, &cmd, 4);

	uint32_t op = cmd % 4u;
	int fd = -1, ret = -1;
	errno = 0;
	gf_store_log(l->id, cmd, (const char *)req + 4);

	pthread_mutex_lock(&s->lock);
	if (op == 0 || op == 1) {
		const tz_gpfile_read_req_t *r = (const void *)req;
		size_t hdr = op ? offsetof(tz_gpfile_write_req_t, buf)
				: offsetof(tz_gpfile_read_rsp_t, buf);
		size_t cap = size > hdr ? size - hdr : 0;
		if (r->offset < 0 || r->count > cap ||
		    (uint64_t)r->offset + r->count > GF_STORE_LIMIT) {
			errno = EINVAL;
			goto done;
		}
		fd = gf_store_openat(s, r->pathname,
				     op ? (O_RDWR | O_CREAT) : O_RDONLY,
				     l->read_only);
		if (fd < 0)
			goto done;
		uint32_t moved = 0;
		if (op) {
			const tz_gpfile_write_req_t *w = (const void *)req;
			while (moved < r->count) {
				ssize_t n = pwrite(fd, w->buf + moved,
						   r->count - moved,
						   (off_t)r->offset + moved);
				if (n < 0 && errno == EINTR)
					continue;
				if (n <= 0)
					goto done;
				moved += (uint32_t)n;
			}
			if (fsync(fd) || fsync(s->dir_fd))
				goto done;
			((tz_gpfile_write_rsp_t *)mem)->num_bytes_written = moved;
		} else {
			tz_gpfile_read_rsp_t *o = (void *)mem;
			while (moved < r->count) {
				ssize_t n = pread(fd, o->buf + moved,
						  r->count - moved,
						  (off_t)r->offset + moved);
				if (n < 0 && errno == EINTR)
					continue;
				if (n < 0)
					goto done;
				if (!n)
					break;
				moved += (uint32_t)n;
			}
			o->num_bytes_read = moved;
		}
		ret = 0;
	} else if (op == 2) {
		char name[80];
		if (l->read_only) {
			errno = EROFS;
		} else if (gf_store_sanitize((const char *)req + 4, name) == 0 &&
			   s->dir_fd >= 0) {
			ret = unlinkat(s->dir_fd, name, 0);
			if (!ret)
				ret = fsync(s->dir_fd);
		}
	} else {
		const tz_gpfile_rename_req_t *r = (const void *)req;
		char a[80], b[80];
		if (l->read_only) {
			errno = EROFS;
		} else if (gf_store_sanitize(r->from, a) == 0 &&
			   gf_store_sanitize(r->to, b) == 0 &&
			   s->dir_fd >= 0) {
			ret = renameat(s->dir_fd, a, s->dir_fd, b);
			if (!ret)
				ret = fsync(s->dir_fd);
		}
	}
done:
	if (fd >= 0)
		close(fd);
	int err = ret ? (errno ? errno : EIO) : 0;
	pthread_mutex_unlock(&s->lock);
	((tz_gpfile_err_rsp_t *)mem)->err = err;
	explicit_bzero(req, size);
	free(req);
	return 0;
}

static void *gf_listener_thread(void *arg)
{
	struct gf_listener *l = arg;
	uint8_t *buf = calloc(1, l->size);
	if (!buf)
		return NULL;

	while (!worker_stopping) {
		struct qcom_qseecom_listener_buf io = {
			.buf_ptr = (uintptr_t)buf,
			.buf_size = l->size,
			.status = 0,
		};
		if (ioctl(l->fd, QCOM_QSEECOM_IOC_LISTENER_WAIT, &io) < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == ETIMEDOUT)
				continue;
			if (!worker_stopping)
				fprintf(stderr, "gf3626-qseecom-worker: listener %#x wait: %s\n",
					l->id, strerror(errno));
			break;
		}
		int st = (l->id == GF_LST_FS_ID)
			? gf_handle_fs(l, buf, l->size)
			: gf_handle_gpfs(l, buf, l->size);
		struct qcom_qseecom_listener_buf rep = {
			.buf_ptr = (uintptr_t)buf,
			/* qcom_qseecom_app.c requires reply buf_size == registered size */
			.buf_size = l->size,
			.status = st ? -1 : 0,
		};
		if (ioctl(l->fd, QCOM_QSEECOM_IOC_LISTENER_REPLY, &rep) < 0) {
			if (!worker_stopping)
				fprintf(stderr, "gf3626-qseecom-worker: listener %#x reply: %s\n",
					l->id, strerror(errno));
			break;
		}
	}
	explicit_bzero(buf, l->size);
	free(buf);
	return NULL;
}

static int gf_start_listeners(struct gf_ctx *g)
{
	memset(&g->store, 0, sizeof(g->store));
	g->store.dir_fd = -1;
	for (size_t i = 0; i < GF_OPEN_SLOTS; i++)
		g->store.files[i] = -1;
	pthread_mutex_init(&g->store.lock, NULL);

	const char *sdir = g->store_dir ? g->store_dir : GF_STORE_ROOT;
	if (!g->read_only) {
		(void)mkdir(sdir, 0700);
		g->store.dir_fd = open(sdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (g->store.dir_fd < 0) {
			fprintf(stderr, "gf3626-qseecom-worker: open store %s: %s\n",
				sdir, strerror(errno));
			return -errno;
		}
	}

	const struct { uint32_t id; uint32_t size; } specs[GF_NUM_LISTENERS] = {
		{ GF_LST_FS_ID, GF_LST_FS_SIZE },
		{ GF_LST_GPFS_ID, GF_LST_GPFS_SIZE },
	};
	for (size_t i = 0; i < GF_NUM_LISTENERS; i++) {
		struct gf_listener *l = &g->listeners[i];
		l->store = &g->store;
		l->id = specs[i].id;
		l->size = specs[i].size;
		l->read_only = g->read_only;
		l->fd = open(GF_QSEECOM_DEVICE, O_RDWR | O_CLOEXEC);
		if (l->fd < 0)
			return -errno;
		struct qcom_qseecom_listener_reg reg = {
			.listener_id = l->id,
			.buf_size = l->size,
		};
		if (ioctl(l->fd, QCOM_QSEECOM_IOC_REGISTER_LISTENER, &reg) < 0) {
			int e = errno;
			close(l->fd);
			l->fd = -1;
			if (e == EEXIST && l->id == GF_LST_GPFS_ID) {
				fprintf(stderr, "gf3626-qseecom-worker: listener 0x7000 already registered (shared with qseecom-secure-storage)\n");
				continue;
			}
			fprintf(stderr, "gf3626-qseecom-worker: register listener %#x (size=%u) failed: %s\n",
				l->id, l->size, strerror(e));
			return -e;
		}
		if (pthread_create(&l->thread, NULL, gf_listener_thread, l) != 0) {
			fprintf(stderr, "gf3626-qseecom-worker: pthread_create for listener %#x failed\n",
				l->id);
			close(l->fd);
			l->fd = -1;
			return -ENOMEM;
		}
		l->started = true;
	}
	return 0;
}

static void gf_stop_listeners(struct gf_ctx *g)
{
	worker_stopping = 1;
	for (size_t i = 0; i < GF_NUM_LISTENERS; i++) {
		struct gf_listener *l = &g->listeners[i];
		if (l->started) {
			(void)pthread_kill(l->thread, SIGUSR1);
			pthread_join(l->thread, NULL);
			l->started = false;
		}
		if (l->fd >= 0) {
			close(l->fd);
			l->fd = -1;
		}
	}
	for (size_t i = 0; i < GF_OPEN_SLOTS; i++) {
		if (g->store.files[i] >= 0) {
			close(g->store.files[i]);
			g->store.files[i] = -1;
		}
	}
	if (g->store.dir_fd >= 0) {
		close(g->store.dir_fd);
		g->store.dir_fd = -1;
	}
}

/* ---------- QSEECOM TA load & invoke ---------- */

static uint8_t *read_whole_file(const char *path, size_t *len_out)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return NULL;
	struct stat st;
	if (fstat(fd, &st) < 0 || st.st_size <= 0 || st.st_size > 16 * 1024 * 1024) {
		close(fd);
		return NULL;
	}
	size_t sz = (size_t)st.st_size;
	uint8_t *buf = malloc(sz);
	if (!buf) {
		close(fd);
		return NULL;
	}
	size_t off = 0;
	while (off < sz) {
		ssize_t n = read(fd, buf + off, sz - off);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			free(buf);
			close(fd);
			return NULL;
		}
		off += (size_t)n;
	}
	close(fd);
	*len_out = sz;
	return buf;
}

static int gf_load_ta(struct gf_ctx *g)
{
	const char *dir = g->ta_dir ? g->ta_dir : GF_DEFAULT_TA_DIR;
	char path[PATH_MAX];
	size_t mdt_len = 0;
	snprintf(path, sizeof(path), "%s/gfpho.mdt", dir);
	uint8_t *mdt = read_whole_file(path, &mdt_len);
	if (!mdt) {
		fprintf(stderr, "gf3626-qseecom-worker: cannot read %s\n", path);
		return -ENOENT;
	}
	size_t total = mdt_len;
	uint8_t *img = mdt;
	for (unsigned i = 0; i < GF_NUM_TA_SEGS; i++) {
		size_t slen = 0;
		snprintf(path, sizeof(path), "%s/gfpho.b%02u", dir, i);
		uint8_t *seg = read_whole_file(path, &slen);
		if (!seg) {
			fprintf(stderr, "gf3626-qseecom-worker: cannot read %s\n", path);
			free(img);
			return -ENOENT;
		}
		uint8_t *grown = realloc(img, total + slen);
		if (!grown) {
			free(seg);
			free(img);
			return -ENOMEM;
		}
		img = grown;
		memcpy(img + total, seg, slen);
		total += slen;
		free(seg);
	}

	struct qcom_qseecom_load ld = {
		.img_ptr = (uintptr_t)img,
		.img_len = (uint32_t)total,
		.mdt_len = (uint32_t)mdt_len,
	};
	int rc = 0;
	if (ioctl(g->app_fd, QCOM_QSEECOM_IOC_LOAD, &ld) < 0) {
		rc = -errno;
		fprintf(stderr, "gf3626-qseecom-worker: IOC_LOAD gfpho failed: %s\n",
			strerror(-rc));
	} else {
		g->app_id = ld.app_id;
		g->ta_loaded = true;
	}
	free(img);
	return rc;
}

/* Forward raw 256-byte keymaster64 0x205 (auth_type=2) response into gfpho
 * (target=2, cmd=0x6d) as verified in libgf_ca.so get_key_from_keymaster().
 * Never logs any key bytes and zeroes buffers immediately. */
static int gf_sync_hmac_key(struct gf_ctx *g)
{
	struct qcom_qseecom_lookup lk = { 0 };
	memcpy(lk.name, "keymaster64", sizeof("keymaster64"));
	if (ioctl(g->app_fd, QCOM_QSEECOM_IOC_LOOKUP, &lk) < 0 || !lk.app_id)
		return errno ? -errno : -ENOENT;

	uint32_t km_req[2] = { GF_KM_CMD_GET_AUTH_TOKEN_KEY, GF_HW_AUTH_FINGERPRINT };
	uint8_t km_rsp[GF_KM_AUTH_KEY_RSP_SIZE] = { 0 };
	struct qcom_qseecom_send s = {
		.app_id = lk.app_id,
		.req_len = sizeof(km_req),
		.rsp_len = sizeof(km_rsp),
		.req_ptr = (uintptr_t)km_req,
		.rsp_ptr = (uintptr_t)km_rsp,
	};
	if (ioctl(g->app_fd, QCOM_QSEECOM_IOC_SEND, &s) < 0) {
		int e = errno;
		explicit_bzero(km_rsp, sizeof(km_rsp));
		return -e;
	}
	int32_t km_st = (int32_t)gf_get32(km_rsp + 0);
	uint32_t off = gf_get32(km_rsp + 4);
	uint32_t klen = gf_get32(km_rsp + 8);
	if (km_st != 0 || off < 12 || !klen || off + klen > sizeof(km_rsp)) {
		explicit_bzero(km_rsp, sizeof(km_rsp));
		fprintf(stderr, "gf3626-qseecom-worker: km 0x205 st=%d off=%u len=%u\n",
			km_st, off, klen);
		return -EIO;
	}

	uint32_t side_len = gf_qsee_side_len(sizeof(km_rsp));
	uint8_t *side = calloc(1, side_len);
	if (!side) {
		explicit_bzero(km_rsp, sizeof(km_rsp));
		return -ENOMEM;
	}
	memcpy(side, km_rsp, sizeof(km_rsp));
	explicit_bzero(km_rsp, sizeof(km_rsp));

	uint8_t req[GF_QSEE_REQ_SIZE];
	uint8_t rsp[GF_QSEE_RSP_SIZE] = { 0 };
	gf_qsee_encode_req(req, ++g->seq, GF_TARGET_KM_HMAC,
			   (uint64_t)monotonic_ms(), GF_CMD_SET_HMAC_KEY,
			   sizeof(km_rsp));
	struct qcom_qseecom_send_data sd = {
		.send = {
			.app_id = g->app_id,
			.req_len = sizeof(req),
			.rsp_len = sizeof(rsp),
			.req_ptr = (uintptr_t)req,
			.rsp_ptr = (uintptr_t)rsp,
		},
		.data_ptr = (uintptr_t)side,
		.data_len = side_len,
		.data_offset = 0u,
	};
	int rc = 0;
	if (ioctl(g->app_fd, QCOM_QSEECOM_IOC_SEND_DATA, &sd) < 0) {
		rc = -errno;
	} else {
		int32_t st = gf_qsee_decode_status(rsp);
		if (st != 0)
			rc = -EIO;
		fprintf(stderr, "gf3626-qseecom-worker: gfpho set_hmac_key(0x6d) st=%d\n", st);
	}
	explicit_bzero(side, side_len);
	free(side);
	return rc;
}

static int gf_invoke(struct gf_ctx *g, uint32_t cmd_id,
		     void *payload, uint32_t plen)
{
	if (!g->ta_loaded)
		return -ENODEV;
	uint32_t side_len = gf_qsee_side_len(plen);
	if (side_len > g->side_cap) {
		uint8_t *grown = realloc(g->side_buf, side_len);
		if (!grown)
			return -ENOMEM;
		g->side_buf = grown;
		g->side_cap = side_len;
	}
	if (payload && plen)
		memcpy(g->side_buf, payload, plen);
	if (side_len > plen)
		memset(g->side_buf + plen, 0, side_len - plen);

	uint8_t req[GF_QSEE_REQ_SIZE];
	uint8_t rsp[GF_QSEE_RSP_SIZE] = { 0 };
	gf_qsee_encode_req(req, ++g->seq, GF_TARGET_HAL,
			   (uint64_t)monotonic_ms(), cmd_id, plen);

	struct qcom_qseecom_send_data sd = {
		.send = {
			.app_id = g->app_id,
			.req_len = sizeof(req),
			.rsp_len = sizeof(rsp),
			.req_ptr = (uintptr_t)req,
			.rsp_ptr = (uintptr_t)rsp,
		},
		.data_ptr = (uintptr_t)g->side_buf,
		.data_len = side_len,
		.data_offset = 0u,
	};
	if (ioctl(g->app_fd, QCOM_QSEECOM_IOC_SEND_DATA, &sd) < 0) {
		int e = errno;
		fprintf(stderr, "gf3626-qseecom-worker: cmd=0x%x send_data: %s\n",
			cmd_id, strerror(e));
		g->broken = true;
		return -e;
	}
	int32_t st = gf_qsee_decode_status(rsp);
	if (payload && plen)
		memcpy(payload, g->side_buf, plen);
	return st;
}

/* ---------- Power, IRQ, lifecycle ---------- */

static int gf_power_on(struct gf_ctx *g)
{
	if (g->powered)
		return 0;
	if (g->fp_fd < 0)
		return -ENODEV;
	if (ioctl(g->fp_fd, TEE_FP_IOC_ENABLE_POWER) < 0)
		return -errno;
	g->powered = true;
	return 0;
}

static void gf_power_off(struct gf_ctx *g)
{
	if (!g->powered || g->fp_fd < 0)
		return;
	if (g->initialized && g->ta_loaded && !g->broken) {
		uint8_t ex[GF_LEN_EXIT] = { 0 };
		(void)gf_invoke(g, GF_CMD_EXIT, ex, sizeof(ex));
	}
	g->initialized = false;
	(void)ioctl(g->fp_fd, TEE_FP_IOC_DISABLE_POWER);
	g->powered = false;
}

static void gf_drain_irq(struct gf_ctx *g)
{
	struct pollfd p = { .fd = g->fp_fd, .events = POLLIN };
	while (poll(&p, 1, 0) > 0 && (p.revents & POLLIN)) {
		uint32_t seq;
		if (read(g->fp_fd, &seq, sizeof(seq)) <= 0)
			break;
	}
}

static int gf_irq_level(struct gf_ctx *g)
{
	struct tee_fp_state st = { 0 };
	if (ioctl(g->fp_fd, TEE_FP_IOC_GET_STATE, &st) < 0)
		return -errno;
	return st.irq_level ? 1 : 0;
}

static int gf_cancel_sensor(struct gf_ctx *g)
{
	uint8_t buf[GF_LEN_CANCEL] = { 0 };
	int st = gf_invoke(g, GF_CMD_CANCEL, buf, sizeof(buf));
	return st < 0 ? st : 0;
}

static int gf_ensure_init(struct gf_ctx *g)
{
	if (g->initialized)
		return 0;
	int rc = gf_power_on(g);
	if (rc)
		return rc;

	uint8_t detect[GF_LEN_DETECT_SENSOR] = { 0 };
	int st = -EIO;
	for (int attempt = 0; attempt < 4; attempt++) {
		memset(detect, 0, sizeof(detect));
		st = gf_invoke(g, GF_CMD_DETECT_SENSOR, detect, sizeof(detect));
		if (st == 0)
			break;
		if (st < 0)
			return st;
		(void)ioctl(g->fp_fd, TEE_FP_IOC_RESET);
		usleep(20000);
	}
	if (st != 0) {
		fprintf(stderr, "gf3626-qseecom-worker: detect_sensor failed: %d\n", st);
		return -EIO;
	}
	if (detect[GF_DETECT_CFG_OFF] != GF_CHIP_GF3626ZS1)
		fprintf(stderr, "gf3626-qseecom-worker: unexpected chip_type=0x%x\n",
			detect[GF_DETECT_CFG_OFF]);

	uint8_t init[GF_LEN_INIT] = { 0 };
	st = gf_invoke(g, GF_CMD_INIT, init, sizeof(init));
	if (st != 0) {
		fprintf(stderr, "gf3626-qseecom-worker: init failed: %d\n", st);
		return st < 0 ? st : -EIO;
	}

	/* phoenix libgf_hal.so has no ASP/mistouch model symbols; skip upload. */

	uint8_t fin[GF_LEN_INIT_FINISHED] = { 0 };
	st = gf_invoke(g, GF_CMD_INIT_FINISHED, fin, sizeof(fin));
	if (st != 0) {
		fprintf(stderr, "gf3626-qseecom-worker: init_finished failed: %d\n", st);
		return st < 0 ? st : -EIO;
	}

	uint8_t grp[GF_LEN_SET_ACTIVE_GROUP];
	gf_build_set_active_group(grp, GF_NATIVE_GROUP);
	st = gf_invoke(g, GF_CMD_SET_ACTIVE_GROUP, grp, sizeof(grp));
	if (st != 0) {
		fprintf(stderr, "gf3626-qseecom-worker: set_active_group failed: %d\n", st);
		return st < 0 ? st : -EIO;
	}

	(void)gf_cancel_sensor(g);
	gf_drain_irq(g);
	g->initialized = true;
	return 0;
}

static int gf_process_irq(struct gf_ctx *g, uint32_t *irq_type_out)
{
	uint8_t *buf = g->irq_buf;
	gf_build_irq(buf);

	int st = gf_invoke(g, GF_CMD_IRQ, buf, GF_LEN_IRQ);
	if (st < 0)
		return st;

	uint32_t irq_type = gf_get32(buf + GF_IRQ_TYPE_OFF);
	uint32_t step = gf_get32(buf + GF_IRQ_STEP_OFF);
	/* hal_milan_an_series_irq loops when step == 4 or step == 5 */
	if (st == 0 && step == 4u) {
		st = gf_invoke(g, GF_CMD_IRQ, buf, GF_LEN_IRQ);
		if (st < 0)
			return st;
		irq_type |= gf_get32(buf + GF_IRQ_TYPE_OFF);
		step = gf_get32(buf + GF_IRQ_STEP_OFF);
	}
	if (st == 0 && step == 5u) {
		st = gf_invoke(g, GF_CMD_IRQ, buf, GF_LEN_IRQ);
		if (st < 0)
			return st;
		irq_type |= gf_get32(buf + GF_IRQ_TYPE_OFF);
		step = gf_get32(buf + GF_IRQ_STEP_OFF);
	}
	/* Phonewave GF3626 multi-step follow-up for finger-down/match-retry */
	if ((irq_type & GF_IRQ_FINGER_DOWN_MASK) && step == 2u &&
	    gf_get32(buf + GF_IRQ_OP_OFF) != 0x2fu) {
		st = gf_invoke(g, GF_CMD_IRQ, buf, GF_LEN_IRQ);
		if (st < 0)
			return st;
		irq_type |= gf_get32(buf + GF_IRQ_TYPE_OFF);
		step = gf_get32(buf + GF_IRQ_STEP_OFF);
	}
	if (st == (int)GF_ERROR_MATCH_FAIL_AND_RETRY) {
		st = gf_invoke(g, GF_CMD_IRQ, buf, GF_LEN_IRQ);
		if (st < 0)
			return st;
		irq_type |= gf_get32(buf + GF_IRQ_TYPE_OFF);
		step = gf_get32(buf + GF_IRQ_STEP_OFF);
	}
	{
		static unsigned irq_cnt;
		irq_cnt++;
		if (irq_cnt <= 20 || (irq_cnt % 100) == 0 || irq_type != 0 || st != 0)
			fprintf(stderr, "gf3626-irq[%u]: st=%d type=%#x op=%u step=%u rw=%u rem=%u fid=%u\n",
				irq_cnt, st, irq_type,
				gf_get32(buf + GF_IRQ_OP_OFF),
				step,
				gf_get32(buf + GF_IRQ_RW_SPI_OFF),
				gf_get16(buf + GF_IRQ_SAMPLES_REM_OFF),
				gf_get32(buf + GF_IRQ_FID_OFF));
	}
	if (irq_type & GF_IRQ_RESET_MASK) {
		fprintf(stderr, "gf3626-qseecom-worker: sensor requested reset (irq=0x%x)\n",
			irq_type);
		(void)ioctl(g->fp_fd, TEE_FP_IOC_RESET);
	}
	if (irq_type_out)
		*irq_type_out = irq_type;
	return st;
}

static int read_control_line(struct gf_ctx *g, char *line, size_t cap, int timeout_ms)
{
	size_t used = 0;
	int64_t deadline = timeout_ms >= 0 ? monotonic_ms() + timeout_ms : INT64_MAX;

	while (used + 1 < cap) {
		if (worker_stopping)
			return -ECANCELED;
		if (g->resident)
			resident_notify("WATCHDOG=1");
		int wait = 500;
		if (timeout_ms >= 0) {
			int64_t rem = deadline - monotonic_ms();
			if (rem <= 0)
				return -ETIMEDOUT;
			if (rem < wait)
				wait = (int)rem;
		}
		struct pollfd p = { .fd = g->ctrl_fd, .events = POLLIN };
		int r = poll(&p, 1, wait);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return -errno;
		if (!r)
			continue;
		if (p.revents & (POLLERR | POLLNVAL))
			return -EIO;
		char c;
		ssize_t n = read(g->ctrl_fd, &c, 1);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -ECANCELED;
		if (c == '\n') {
			line[used] = '\0';
			return 0;
		}
		if ((unsigned char)c < ' ' || (unsigned char)c > '~')
			return -EPROTO;
		line[used++] = c;
	}
	return -EOVERFLOW;
}

static int gf_wait_irq(struct gf_ctx *g, bool allow_suspend, int timeout_ms)
{
	int64_t deadline = timeout_ms >= 0 ? monotonic_ms() + timeout_ms : INT64_MAX;

	if (gf_irq_level(g) > 0) {
		gf_drain_irq(g);
		return 0;
	}
	while (!worker_stopping) {
		if (g->resident)
			resident_notify("WATCHDOG=1");
		int wait = 500;
		if (timeout_ms >= 0) {
			int64_t rem = deadline - monotonic_ms();
			if (rem <= 0)
				return -ETIMEDOUT;
			if (rem < wait)
				wait = (int)rem;
		}
		struct pollfd p[2] = {
			{ .fd = g->ctrl_fd, .events = POLLIN },
			{ .fd = g->fp_fd, .events = POLLIN },
		};
		int r = poll(p, g->ctrl_fd >= 0 ? 2 : 1, wait);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return -errno;
		if (!r)
			continue;
		if (g->ctrl_fd >= 0 && (p[0].revents & (POLLIN | POLLHUP | POLLERR))) {
			if (allow_suspend && (p[0].revents & POLLIN)) {
				char cmd[32];
				if (!read_control_line(g, cmd, sizeof(cmd), 1000) &&
				    !strcmp(cmd, "suspend")) {
					if (emit_line(g, "UFW1 suspended") < 0)
						return -EPIPE;
					if (read_control_line(g, cmd, sizeof(cmd), -1) < 0)
						return -ECANCELED;
					if (!strcmp(cmd, "resume")) {
						if (emit_line(g, "UFW1 resumed") < 0)
							return -EPIPE;
						return 2;
					}
				}
			}
			return -ECANCELED;
		}
		if (p[1].revents & POLLIN) {
			uint32_t seq;
			if (read(g->fp_fd, &seq, sizeof(seq)) <= 0)
				return -EIO;
			return 0;
		}
	}
	return -ECANCELED;
}

static int gf_wait_finger_up(struct gf_ctx *g, int timeout_ms)
{
	int64_t deadline = timeout_ms >= 0 ? monotonic_ms() + timeout_ms : INT64_MAX;
	while (!worker_stopping) {
		int rem = -1;
		if (timeout_ms >= 0) {
			int64_t left = deadline - monotonic_ms();
			if (left <= 0)
				return -ETIMEDOUT;
			rem = (int)left;
		}
		int wr = gf_wait_irq(g, false, rem);
		if (wr < 0)
			return wr;
		uint32_t irq_type = 0;
		int st = gf_process_irq(g, &irq_type);
		if (st < 0)
			return st;
		if (irq_type & GF_IRQ_FINGER_UP_MASK)
			return 0;
	}
	return -ECANCELED;
}

static int gf_save_template(struct gf_ctx *g, uint32_t gid, uint32_t fid)
{
	uint8_t buf[GF_LEN_SAVE] = { 0 };
	gf_put32(buf + GF_TA_HDR_SIZE, gid);
	gf_put32(buf + GF_TA_HDR_SIZE + 4u, fid);
	int st = gf_invoke(g, GF_CMD_SAVE, buf, sizeof(buf));
	if (st != 0) {
		fprintf(stderr, "gf3626-qseecom-worker: save(gid=%u, fid=%u) failed: %d\n",
			gid, fid, st);
		return st < 0 ? st : -EIO;
	}
	return 0;
}

static int gf_authorize(struct gf_ctx *g, uint8_t hat_out[GF_HAT_SIZE])
{
	uint8_t pre[GF_LEN_PRE_ENROLL] = { 0 };
	int st = gf_invoke(g, GF_CMD_PRE_ENROLL, pre, sizeof(pre));
	if (st != 0) {
		fprintf(stderr, "gf3626-qseecom-worker: pre_enroll failed: %d\n", st);
		return st < 0 ? st : -EIO;
	}
	uint64_t challenge = gf_get64(pre + GF_TA_HDR_SIZE);
	if (!challenge)
		return -EPROTO;

	int rc;
	if (authorization_available()) {
		rc = worker_authorize(NULL, challenge, hat_out);
	} else {
		if (fprintf(g->records, "UFW1 challenge %llu\n",
			    (unsigned long long)challenge) < 0 ||
		    fflush(g->records))
			return -EPIPE;
		char line[16];
		rc = read_control_line(g, line, sizeof(line), 30000);
		if (!rc && strcmp(line, "hat"))
			rc = -ENOKEY;
		size_t used = 0;
		int64_t deadline = monotonic_ms() + 30000;
		while (!rc && used < GF_HAT_SIZE) {
			if (worker_stopping) {
				rc = -ECANCELED;
				break;
			}
			if (g->resident)
				resident_notify("WATCHDOG=1");
			int64_t rem = deadline - monotonic_ms();
			if (rem <= 0) {
				rc = -ETIMEDOUT;
				break;
			}
			struct pollfd p = { .fd = g->ctrl_fd, .events = POLLIN };
			int r = poll(&p, 1, rem > 500 ? 500 : (int)rem);
			if (r < 0 && errno == EINTR)
				continue;
			if (r < 0) {
				rc = -errno;
				break;
			}
			if (!r)
				continue;
			ssize_t n = read(g->ctrl_fd, hat_out + used, GF_HAT_SIZE - used);
			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0)
				rc = -ENOKEY;
			else
				used += (size_t)n;
		}
	}
	if (rc)
		explicit_bzero(hat_out, GF_HAT_SIZE);
	return rc;
}

static int do_enroll(struct gf_ctx *g)
{
	if (g->read_only)
		return -EROFS;
	int rc = gf_ensure_init(g);
	if (rc)
		return rc;

	uint8_t hat[GF_HAT_SIZE] = { 0 };
	rc = gf_authorize(g, hat);
	if (rc)
		return rc;

	uint8_t ebuf[GF_LEN_ENROLL];
	gf_build_enroll(ebuf, GF_NATIVE_GROUP, hat);
	explicit_bzero(hat, sizeof(hat));

	int st = gf_invoke(g, GF_CMD_ENROLL, ebuf, sizeof(ebuf));
	explicit_bzero(ebuf, sizeof(ebuf));
	fprintf(stderr, "gf3626-qseecom-worker: GF_CMD_ENROLL st=%d\n", st);
	if (st != 0) {
		fprintf(stderr, "gf3626-qseecom-worker: enroll start failed: %d\n", st);
		uint8_t post[GF_LEN_POST_ENROLL] = { 0 };
		(void)gf_invoke(g, GF_CMD_POST_ENROLL, post, sizeof(post));
		return st < 0 ? st : -EACCES;
	}
	gf_drain_irq(g);

	rc = emit_line(g, "UFW1 prepared");
	if (rc)
		goto abort_enroll;

	uint32_t total = 0, last_rem = 1, fid = 0, gid = GF_NATIVE_GROUP;
	for (int iter = 0; iter < 120 && !worker_stopping; iter++) {
		char cmd[64];
		rc = read_control_line(g, cmd, sizeof(cmd), 120000);
		if (rc)
			goto abort_enroll;
		if (strcmp(cmd, "capture")) {
			rc = -EPROTO;
			goto abort_enroll;
		}

		bool finger_up = false, got_image = false;
		int img_status = (int)GF_ERROR_ACQUIRED_PARTIAL;
		while (!got_image && !worker_stopping) {
			rc = gf_wait_irq(g, false, 120000);
			if (rc < 0)
				goto abort_enroll;
			uint32_t irq_type = 0;
			int ir = gf_process_irq(g, &irq_type);
			if (ir < 0) {
				rc = ir;
				goto abort_enroll;
			}
			if (irq_type & GF_IRQ_FINGER_UP_MASK)
				finger_up = true;
			if ((irq_type & GF_IRQ_IMAGE_MASK) ||
			    (ir != 0 && gf_is_retryable_status((uint32_t)ir))) {
				got_image = true;
				img_status = ir;
			}
		}
		if (!got_image) {
			rc = -ECANCELED;
			goto abort_enroll;
		}
		rc = emit_line(g, "UFW1 captured");
		if (rc)
			goto abort_enroll;

		uint32_t sample_code = 3, rem = last_rem;
		if (img_status == 0) {
			gid = gf_get32(g->irq_buf + GF_IRQ_GID_OFF);
			fid = gf_get32(g->irq_buf + GF_IRQ_FID_OFF);
			rem = gf_get16(g->irq_buf + GF_IRQ_SAMPLES_REM_OFF);
			if (total == 0)
				total = rem + 1u;
			if (total > 100u)
				total = 100u;
			last_rem = rem;
			sample_code = 0;
		} else {
			if (total == 0) {
				total = 15u;
				rem = 15u;
			}
			sample_code = 3;
		}
		if (fprintf(g->records, "UFW1 sample %u %u 0 %u\n",
			    sample_code, rem, total) < 0 || fflush(g->records)) {
			rc = -EPIPE;
			goto abort_enroll;
		}
		rc = read_control_line(g, cmd, sizeof(cmd), 10000);
		if (rc)
			goto abort_enroll;
		if (strcmp(cmd, "finish")) {
			rc = -EPROTO;
			goto abort_enroll;
		}
		if (sample_code == 0 && rem == 0) {
			if (!fid) {
				rc = -EIO;
				goto abort_enroll;
			}
			rc = gf_save_template(g, gid, fid);
			if (rc)
				goto abort_enroll;
			uint8_t post[GF_LEN_POST_ENROLL] = { 0 };
			(void)gf_invoke(g, GF_CMD_POST_ENROLL, post, sizeof(post));
			(void)gf_cancel_sensor(g);
			if (!g->resident)
				gf_power_off(g);
			rc = emit_line(g, "UFW1 cleaned");
			if (rc)
				return rc;
			if (fprintf(g->records, "UFF1 result 0 %u\n", fid) < 0 ||
			    fflush(g->records))
				return -EPIPE;
			return 0;
		}
		if (!finger_up) {
			rc = gf_wait_finger_up(g, -1);
			if (rc)
				goto abort_enroll;
		}
		rc = emit_line(g, "UFW1 idle");
		if (rc)
			goto abort_enroll;
	}
	rc = -ECANCELED;
abort_enroll:
	if (!g->broken && g->ta_loaded) {
		uint8_t post[GF_LEN_POST_ENROLL] = { 0 };
		(void)gf_cancel_sensor(g);
		(void)gf_invoke(g, GF_CMD_POST_ENROLL, post, sizeof(post));
	}
	return rc;
}

static int gf_arm_authenticate(struct gf_ctx *g)
{
	uint8_t abuf[GF_LEN_AUTHENTICATE];
	gf_build_authenticate(abuf, GF_NATIVE_GROUP, 0u);
	int st = gf_invoke(g, GF_CMD_AUTHENTICATE, abuf, sizeof(abuf));
	if (st != 0) {
		fprintf(stderr, "gf3626-qseecom-worker: authenticate start failed: %d\n", st);
		return st < 0 ? st : -EIO;
	}
	gf_drain_irq(g);
	return 0;
}

static int do_verify(struct gf_ctx *g)
{
	int rc = gf_ensure_init(g);
	if (rc)
		return rc;
	rc = gf_arm_authenticate(g);
	if (rc)
		return rc;
	rc = emit_line(g, "UFW1 standby");
	if (rc)
		goto abort_verify;

	bool finger_up = false, got_image = false;
	int img_status = (int)GF_ERROR_NOT_MATCH;
	while (!worker_stopping) {
		rc = gf_wait_irq(g, true, -1);
		if (rc < 0)
			goto abort_verify;
		if (rc == 1) {
			rc = gf_arm_authenticate(g);
			if (rc)
				goto abort_verify;
			continue;
		}
		if (rc == 2)
			continue;
		uint32_t irq_type = 0;
		int ir = gf_process_irq(g, &irq_type);
		if (ir < 0) {
			rc = ir;
			goto abort_verify;
		}
		if (irq_type & GF_IRQ_FINGER_UP_MASK)
			finger_up = true;
		if (irq_type & GF_IRQ_IMAGE_MASK) {
			got_image = true;
			img_status = ir;
			break;
		}
		if (irq_type & GF_IRQ_FINGER_DOWN_MASK)
			break;
		if (irq_type & GF_IRQ_RESET_MASK) {
			rc = gf_arm_authenticate(g);
			if (rc)
				goto abort_verify;
		}
	}
	if (worker_stopping) {
		rc = -ECANCELED;
		goto abort_verify;
	}
	rc = emit_line(g, "UFW1 down");
	if (rc)
		goto abort_verify;

	char cmd[64];
	for (;;) {
		rc = read_control_line(g, cmd, sizeof(cmd), 15000);
		if (rc)
			goto abort_verify;
		if (!strcmp(cmd, "suspend")) {
			rc = emit_line(g, "UFW1 suspend-busy");
			if (rc)
				goto abort_verify;
			continue;
		}
		if (strcmp(cmd, "capture")) {
			rc = -EPROTO;
			goto abort_verify;
		}
		break;
	}
	while (!got_image && !worker_stopping) {
		rc = gf_wait_irq(g, false, 5000);
		if (rc < 0) {
			if (rc == -ETIMEDOUT) {
				img_status = (int)GF_ERROR_TOO_FAST;
				got_image = true;
				break;
			}
			goto abort_verify;
		}
		uint32_t irq_type = 0;
		int ir = gf_process_irq(g, &irq_type);
		if (ir < 0) {
			rc = ir;
			goto abort_verify;
		}
		if (irq_type & GF_IRQ_FINGER_UP_MASK)
			finger_up = true;
		if ((irq_type & GF_IRQ_IMAGE_MASK) ||
		    (ir != 0 && (ir == (int)GF_ERROR_NOT_MATCH ||
				 gf_is_retryable_status((uint32_t)ir)))) {
			got_image = true;
			img_status = ir;
		}
	}
	rc = emit_line(g, "UFW1 captured");
	if (rc)
		goto abort_verify;

	uint32_t code = 1, fid = 0;
	if (img_status == 0) {
		uint32_t gid = gf_get32(g->irq_buf + GF_IRQ_GID_OFF);
		fid = gf_get32(g->irq_buf + GF_IRQ_FID_OFF);
		if (fid != 0) {
			code = 0;
			if (!g->read_only && g->irq_buf[GF_IRQ_UPDATE_FLAG_OFF] != 0)
				(void)gf_save_template(g, gid, fid);
		}
	} else if (img_status == (int)GF_ERROR_NOT_MATCH ||
		   img_status == (int)GF_ERROR_MATCH_FAIL_AND_RETRY) {
		code = 1;
	} else if (gf_is_retryable_status((uint32_t)img_status)) {
		code = 3;
	}
	if (fprintf(g->records, "UFW1 sample %u 0 %u 0\n", code, fid) < 0 ||
	    fflush(g->records)) {
		rc = -EPIPE;
		goto abort_verify;
	}
	rc = read_control_line(g, cmd, sizeof(cmd), 10000);
	if (rc)
		goto abort_verify;
	if (strcmp(cmd, "finish")) {
		rc = -EPROTO;
		goto abort_verify;
	}
	if (code != 0 && !finger_up && !worker_stopping)
		(void)gf_wait_finger_up(g, 2500);
	(void)gf_cancel_sensor(g);
	if (!g->resident)
		gf_power_off(g);
	rc = emit_line(g, "UFW1 cleaned");
	if (rc)
		return rc;
	if (fprintf(g->records, "UFF1 result %u %u\n", code, fid) < 0 ||
	    fflush(g->records))
		return -EPIPE;
	return 0;
abort_verify:
	if (!g->broken && g->ta_loaded)
		(void)gf_cancel_sensor(g);
	return rc;
}

static int gf_operate(struct gf_ctx *g, const char *op, uint32_t id)
{
	int rc = 0;
	if (g->fp_fd < 0) {
		g->fp_fd = open(GF_FP_DEVICE, O_RDWR | O_CLOEXEC);
		if (g->fp_fd < 0)
			return -errno;
	}
	if (!strcmp(op, "probe") || !strcmp(op, "open")) {
		rc = gf_ensure_init(g);
		if (!g->resident)
			gf_power_off(g);
		if (!rc)
			rc = emit_line(g, "UFF1 result 0 0");
	} else if (!strcmp(op, "list")) {
		rc = gf_ensure_init(g);
		if (!rc) {
			uint8_t enu[GF_LEN_ENUMERATE] = { 0 };
			int st = gf_invoke(g, GF_CMD_ENUMERATE, enu, sizeof(enu));
			if (st != 0) {
				rc = st < 0 ? st : -EIO;
			} else {
				uint32_t fids[GF_MAX_TEMPLATES] = { 0 };
				uint32_t cnt = gf_parse_enumerate(enu, fids);
				for (uint32_t i = 0; !rc && i < cnt; i++) {
					if (fprintf(g->records, "UFF1 item %u\n", fids[i]) < 0)
						rc = -EPIPE;
				}
			}
		}
		if (!g->resident)
			gf_power_off(g);
		if (!rc)
			rc = emit_line(g, "UFF1 result 0 0");
	} else if (!strcmp(op, "irq-check")) {
		rc = gf_ensure_init(g);
		if (!rc) {
			uint32_t irq_type = 0;
			int st = gf_process_irq(g, &irq_type);
			fprintf(stderr, "gf3626-qseecom-worker: irq-check st=%d irq_type=%#x op=%u step=%u\n",
				st, irq_type,
				gf_get32(g->irq_buf + GF_IRQ_OP_OFF),
				gf_get32(g->irq_buf + GF_IRQ_STEP_OFF));
			rc = st < 0 ? st : 0;
		}
		if (!g->resident)
			gf_power_off(g);
		if (!rc)
			rc = emit_line(g, "UFF1 result 0 0");
	} else if (!strcmp(op, "delete")) {
		if (!id)
			return -EINVAL;
		if (g->read_only)
			return -EROFS;
		rc = gf_ensure_init(g);
		if (!rc) {
			uint8_t rbuf[GF_LEN_REMOVE] = { 0 };
			gf_put32(rbuf + GF_TA_HDR_SIZE, GF_NATIVE_GROUP);
			gf_put32(rbuf + GF_TA_HDR_SIZE + 4u, id);
			int st = gf_invoke(g, GF_CMD_REMOVE, rbuf, sizeof(rbuf));
			if (st != 0)
				rc = st < 0 ? st : -EIO;
		}
		if (!g->resident)
			gf_power_off(g);
		if (!rc)
			rc = emit_line(g, "UFF1 result 0 0");
	} else if (!strcmp(op, "enroll")) {
		rc = do_enroll(g);
	} else if (!strcmp(op, "verify")) {
		rc = do_verify(g);
	} else {
		fprintf(stderr, "gf3626-qseecom-worker: unknown op '%s'\n", op);
		rc = -EINVAL;
	}
	return rc;
}

static bool runtime_private(void)
{
	struct stat d;
	return !lstat(GF_RUNTIME, &d) && S_ISDIR(d.st_mode) && !d.st_uid && !(d.st_mode & 077);
}

static int resident_write(int fd, const void *data, size_t size)
{
	const uint8_t *p = data;
	while (size) {
		ssize_t n = send(fd, p, size, MSG_NOSIGNAL);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -EPIPE;
		p += (size_t)n;
		size -= (size_t)n;
	}
	return 0;
}

static int parse_template_id(const char *s, uint32_t *id_out)
{
	if (!s || s[0] < '0' || s[0] > '9')
		return -EINVAL;
	errno = 0;
	char *end = NULL;
	unsigned long v = strtoul(s, &end, 10);
	if (errno || !end || *end || !v || v > UINT32_MAX)
		return -EINVAL;
	*id_out = (uint32_t)v;
	return 0;
}

static int resident_parse_request(const char *line, char op_out[16], uint32_t *id_out)
{
	*id_out = 0;
	if (strncmp(line, "UFFC1 ", 6))
		return -EPROTO;
	const char *p = line + 6;
	const char *sp = strchr(p, ' ');
	size_t olen = sp ? (size_t)(sp - p) : strlen(p);
	if (!olen || olen >= 16)
		return -EPROTO;
	memcpy(op_out, p, olen);
	op_out[olen] = '\0';
	if (sp) {
		if (strcmp(op_out, "delete") || parse_template_id(sp + 1, id_out))
			return -EPROTO;
	}
	return 0;
}

static const char *resolve_ta_dir(const char *arg)
{
	if (arg && arg[0] && strcmp(arg, "-") != 0)
		return arg;
	const char *env = getenv("GF_TA_DIR");
	if (env && env[0])
		return env;
	return GF_DEFAULT_TA_DIR;
}

static int resident_serve(const char *ta_arg)
{
	if (!runtime_private()) {
		fprintf(stderr, "gf3626-qseecom-worker: %s is missing or not root-only\n", GF_RUNTIME);
		return 1;
	}
	int64_t t0 = monotonic_ms();
	struct gf_ctx g = {
		.app_fd = -1,
		.fp_fd = -1,
		.ctrl_fd = -1,
		.resident = true,
		.ta_dir = resolve_ta_dir(ta_arg),
		.store_dir = getenv("GF_STORE_DIR"),
		.read_only = getenv("GF_READ_ONLY") != NULL,
	};
	g.irq_buf = calloc(1, GF_LEN_IRQ);
	if (!g.irq_buf)
		return 1;

	int ret = 1;
	int listener = -1;
	bool bound = false;
	struct stat owned = { 0 };

	g.app_fd = open(GF_QSEECOM_DEVICE, O_RDWR | O_CLOEXEC);
	if (g.app_fd < 0) {
		fprintf(stderr, "gf3626-qseecom-worker: open %s: %s\n",
			GF_QSEECOM_DEVICE, strerror(errno));
		goto done;
	}
	g.fp_fd = open(GF_FP_DEVICE, O_RDWR | O_CLOEXEC);
	if (g.fp_fd < 0) {
		fprintf(stderr, "gf3626-qseecom-worker: open %s: %s\n",
			GF_FP_DEVICE, strerror(errno));
		goto done;
	}
	if (gf_start_listeners(&g) < 0 || gf_load_ta(&g) < 0)
		goto done;
	if (getenv("GF_SYNC_HMAC_KEY") && gf_sync_hmac_key(&g) < 0)
		goto done;
	if (gf_ensure_init(&g) < 0)
		goto done;

	listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (listener < 0)
		goto done;
	unlink(GF_SOCKET);
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	memcpy(addr.sun_path, GF_SOCKET, sizeof(GF_SOCKET));
	if (bind(listener, (const struct sockaddr *)&addr, sizeof(addr)) ||
	    lstat(GF_SOCKET, &owned))
		goto done;
	bound = true;
	if (chmod(GF_SOCKET, 0600) || listen(listener, 4))
		goto done;

	fprintf(stderr, "GF3626 QSEECOM resident session ready after %lld ms (ta_dir=%s ro=%d)\n",
		(long long)(monotonic_ms() - t0), g.ta_dir, g.read_only ? 1 : 0);
	resident_notify("READY=1\nSTATUS=Holding the GF3626 QSEECOM session; sensor asleep");

	while (!worker_stopping) {
		resident_notify("WATCHDOG=1");
		struct pollfd p = { .fd = listener, .events = POLLIN };
		int ready = poll(&p, 1, 1000);
		if (ready < 0 && errno == EINTR)
			continue;
		if (ready < 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL)))
			goto done;
		if (!ready)
			continue;

		int client = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
		if (client < 0) {
			if (errno == EINTR)
				continue;
			goto done;
		}
		struct ucred peer;
		socklen_t psz = sizeof(peer);
		if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &psz) ||
		    psz != sizeof(peer) || peer.uid) {
			close(client);
			continue;
		}
		g.ctrl_fd = client;
		char line[80], op[16];
		uint32_t id = 0;
		if (read_control_line(&g, line, sizeof(line), 2000) ||
		    resident_parse_request(line, op, &id)) {
			close(client);
			g.ctrl_fd = -1;
			continue;
		}
		int dup_fd = dup(client);
		if (dup_fd < 0) {
			close(client);
			g.ctrl_fd = -1;
			continue;
		}
		FILE *records = fdopen(dup_fd, "w");
		if (!records) {
			close(dup_fd);
			close(client);
			g.ctrl_fd = -1;
			continue;
		}
		g.records = records;
		(void)gf_operate(&g, op, id);
		fclose(records);
		g.records = NULL;
		close(client);
		g.ctrl_fd = -1;

		if (g.broken) {
			fprintf(stderr, "gf3626-qseecom-worker: session broken, exiting for restart\n");
			goto done;
		}
	}
	ret = 0;
done:
	if (listener >= 0)
		close(listener);
	if (bound) {
		struct stat cur;
		if (!lstat(GF_SOCKET, &cur) && cur.st_dev == owned.st_dev &&
		    cur.st_ino == owned.st_ino)
			unlink(GF_SOCKET);
	}
	gf_power_off(&g);
	if (g.fp_fd >= 0)
		close(g.fp_fd);
	if (g.app_fd >= 0)
		close(g.app_fd);
	gf_stop_listeners(&g);
	free(g.side_buf);
	free(g.irq_buf);
	return ret;
}

static int resident_connect(void)
{
	struct stat node, self, server;
	if (!runtime_private() || lstat(GF_SOCKET, &node) || !S_ISSOCK(node.st_mode) ||
	    node.st_uid || (node.st_mode & 077))
		return -1;
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	memcpy(addr.sun_path, GF_SOCKET, sizeof(GF_SOCKET));
	struct ucred peer;
	socklen_t psz = sizeof(peer);
	char exe[80];
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
	    getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &psz) ||
	    psz != sizeof(peer) || peer.uid || peer.pid <= 1)
		goto fail;
	snprintf(exe, sizeof(exe), "/proc/%d/exe", peer.pid);
	if (stat("/proc/self/exe", &self) || stat(exe, &server) ||
	    self.st_dev != server.st_dev || self.st_ino != server.st_ino)
		goto fail;
	return fd;
fail:
	close(fd);
	return -1;
}

static int resident_client(int fd, const char *op, const char *id_str, FILE *records)
{
	char req[80];
	int ret = 1;
	int n = snprintf(req, sizeof(req), "UFFC1 %s%s%s\n", op,
			 id_str ? " " : "", id_str ? id_str : "");
	if (n <= 0 || n >= (int)sizeof(req) || resident_write(fd, req, (size_t)n))
		goto done;

	char received[16385] = { 0 };
	size_t total = 0;
	bool cancelled = false;
	bool interactive = !strcmp(op, "verify") || !strcmp(op, "enroll");
	int64_t deadline = INT64_MAX;

	for (;;) {
		if (worker_stopping && !cancelled) {
			shutdown(fd, SHUT_WR);
			cancelled = true;
			deadline = monotonic_ms() + 15000;
		}
		if (monotonic_ms() >= deadline)
			break;
		struct pollfd p[2] = {
			{ .fd = fd, .events = POLLIN },
			{ .fd = cancelled || !interactive ? -1 : STDIN_FILENO, .events = POLLIN },
		};
		int ready = poll(p, 2, 100);
		if (ready < 0 && errno == EINTR)
			continue;
		if (ready < 0 || (p[0].revents & (POLLERR | POLLNVAL)))
			break;
		if (p[0].revents & (POLLIN | POLLHUP)) {
			char buf[1024];
			ssize_t cnt = read(fd, buf, sizeof(buf));
			if (cnt == 0) {
				if (!cancelled && (!strncmp(received, "UFF1 result ", 12) ||
						   strstr(received, "\nUFF1 result ")))
					ret = 0;
				break;
			}
			if (cnt < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if ((size_t)cnt > sizeof(received) - 1 - total)
				break;
			memcpy(received + total, buf, (size_t)cnt);
			total += (size_t)cnt;
			if (fwrite(buf, 1, (size_t)cnt, records) != (size_t)cnt ||
			    fflush(records))
				break;
		}
		if (p[1].revents & (POLLIN | POLLHUP)) {
			uint8_t buf[256];
			ssize_t cnt = read(STDIN_FILENO, buf, sizeof(buf));
			if (cnt < 0 && errno == EINTR)
				continue;
			if (cnt <= 0) {
				shutdown(fd, SHUT_WR);
				cancelled = true;
				deadline = monotonic_ms() + 15000;
			} else {
				int failed = resident_write(fd, buf, (size_t)cnt);
				explicit_bzero(buf, sizeof(buf));
				if (failed)
					break;
			}
		}
	}
done:
	shutdown(fd, SHUT_RDWR);
	close(fd);
	return ret;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
			"usage: %s <probe|open|list|irq-check|delete|enroll|verify|serve> [ta_dir|-] [id]\n",
			argv[0]);
		return 1;
	}
	const char *op = argv[1];
	(void)prctl(PR_SET_DUMPABLE, 0);

	struct sigaction sa = { 0 };
	sa.sa_handler = on_signal;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	struct sigaction sw = { 0 };
	sw.sa_handler = on_wake;
	sigaction(SIGUSR1, &sw, NULL);
	signal(SIGPIPE, SIG_IGN);

	if (!strcmp(op, "serve"))
		return resident_serve(argc >= 3 ? argv[2] : NULL);

	int rec_fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 4);
	if (rec_fd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0)
		return 2;
	FILE *records = fdopen(rec_fd, "w");
	if (!records) {
		close(rec_fd);
		return 2;
	}

	int resident = resident_connect();
	if (resident >= 0) {
		const char *id_str = (!strcmp(op, "delete") && argc >= 4) ? argv[3] : NULL;
		int status = resident_client(resident, op, id_str, records);
		if (fclose(records))
			status = 1;
		return status ? 1 : 0;
	}

	struct gf_ctx g = {
		.app_fd = -1,
		.fp_fd = -1,
		.ctrl_fd = STDIN_FILENO,
		.ta_dir = resolve_ta_dir(argc >= 3 ? argv[2] : NULL),
		.store_dir = getenv("GF_STORE_DIR"),
		.read_only = getenv("GF_READ_ONLY") != NULL,
		.records = records,
	};
	g.irq_buf = calloc(1, GF_LEN_IRQ);
	if (!g.irq_buf) {
		fclose(records);
		return 1;
	}

	g.app_fd = open(GF_QSEECOM_DEVICE, O_RDWR | O_CLOEXEC);
	if (g.app_fd < 0) {
		fprintf(stderr, "gf3626-qseecom-worker: open %s: %s\n",
			GF_QSEECOM_DEVICE, strerror(errno));
		free(g.irq_buf);
		fclose(records);
		return 1;
	}

	int rc = gf_start_listeners(&g);
	if (!rc)
		rc = gf_load_ta(&g);
	if (!rc && getenv("GF_SYNC_HMAC_KEY"))
		rc = gf_sync_hmac_key(&g);
	if (!rc) {
		uint32_t id = 0;
		if (!strcmp(op, "delete")) {
			if (argc < 4 || parse_template_id(argv[3], &id))
				rc = -EINVAL;
		}
		if (!rc)
			rc = gf_operate(&g, op, id);
	}

	gf_power_off(&g);
	if (g.fp_fd >= 0)
		close(g.fp_fd);
	if (g.app_fd >= 0)
		close(g.app_fd);
	gf_stop_listeners(&g);
	free(g.side_buf);
	free(g.irq_buf);
	if (fclose(records))
		rc = -EPIPE;
	return rc ? 1 : 0;
}
