/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Derived from Phonewave. Copyright (c) 2026 Phonewave contributors.
 * See LICENSES/Phonewave-MIT.txt for the upstream project notice. */
/* Safe read-only diagnostic probe for Qualcomm SM7150 keymaster64 over
 * /dev/qseecom_app. Never loads or unloads keymaster64, never prints secret
 * key material, and never sends enroll/verify/write commands. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/qcom_qseecom.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define KM_DEVICE          "/dev/qseecom_app"
#define KM_APP_NAME        "keymaster64"
#define KM_CMD_GET_AUTHKEY 0x205u
#define KM_AUTH_TYPE_FP    2u
#define KM_CMD_GET_HMAC_SP 0x220eu

static uint32_t le32_get(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void erase(void *p, size_t n)
{
	volatile uint8_t *b = (volatile uint8_t *)p;
	while (n--)
		*b++ = 0;
}

static int km_open_and_lookup(uint32_t *app_id_out)
{
	int fd = open(KM_DEVICE, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open %s failed: errno=%d (%s)\n",
			KM_DEVICE, errno, strerror(errno));
		return -1;
	}
	struct qcom_qseecom_lookup lk = { 0 };
	memcpy(lk.name, KM_APP_NAME, sizeof(KM_APP_NAME));
	if (ioctl(fd, QCOM_QSEECOM_IOC_LOOKUP, &lk) < 0) {
		fprintf(stderr, "LOOKUP %s failed: errno=%d (%s)\n",
			KM_APP_NAME, errno, strerror(errno));
		close(fd);
		return -1;
	}
	if (!lk.app_id) {
		fprintf(stderr, "LOOKUP %s returned app_id=0\n", KM_APP_NAME);
		close(fd);
		return -1;
	}
	*app_id_out = lk.app_id;
	return fd;
}

static int cmd_lookup(void)
{
	uint32_t app_id = 0;
	int fd = km_open_and_lookup(&app_id);
	if (fd < 0)
		return 1;
	printf("LOOKUP %s OK app_id=%u\n", KM_APP_NAME, app_id);
	close(fd);
	return 0;
}

static int cmd_auth_key_check(size_t rsp_cap)
{
	if (rsp_cap < 16 || rsp_cap > 4096) {
		fprintf(stderr, "invalid rsp_cap=%zu (expected 16..4096)\n", rsp_cap);
		return 2;
	}
	uint32_t app_id = 0;
	int fd = km_open_and_lookup(&app_id);
	if (fd < 0)
		return 1;

	uint32_t req[2] = { KM_CMD_GET_AUTHKEY, KM_AUTH_TYPE_FP };
	uint8_t *rsp = calloc(1, rsp_cap);
	if (!rsp) {
		close(fd);
		return 1;
	}
	struct qcom_qseecom_send s = {
		.app_id = app_id,
		.req_len = sizeof(req),
		.rsp_len = (uint32_t)rsp_cap,
		.req_ptr = (uintptr_t)req,
		.rsp_ptr = (uintptr_t)rsp,
	};
	int rc = ioctl(fd, QCOM_QSEECOM_IOC_SEND, &s);
	int saved = errno;
	close(fd);
	if (rc < 0) {
		fprintf(stderr, "SEND 0x%x failed: errno=%d (%s)\n",
			KM_CMD_GET_AUTHKEY, saved, strerror(saved));
		erase(rsp, rsp_cap);
		free(rsp);
		return 1;
	}
	int32_t st = (int32_t)le32_get(rsp + 0);
	uint32_t off = le32_get(rsp + 4);
	uint32_t len = le32_get(rsp + 8);
	bool bounds_ok = (st == 0 && off >= 12 && len > 0 &&
			  off <= rsp_cap && len <= rsp_cap - off);
	unsigned nonzero = 0;
	if (bounds_ok) {
		for (uint32_t i = 0; i < len; i++)
			nonzero |= rsp[off + i];
	}
	/* Intentionally emit metadata only; never print key/blob bytes. */
	printf("GET_AUTH_TOKEN_KEY(0x205,type=2,rsp_cap=%zu) status=%d offset=%u len=%u bounds_ok=%s nonzero=%s\n",
	       rsp_cap, st, off, len, bounds_ok ? "yes" : "no", nonzero ? "yes" : "no");
	erase(rsp, rsp_cap);
	free(rsp);
	return bounds_ok && nonzero ? 0 : 1;
}

static int cmd_hmac_params_probe(void)
{
	uint32_t app_id = 0;
	int fd = km_open_and_lookup(&app_id);
	if (fd < 0)
		return 1;

	/* 4-byte LE cmd (0x220e) + empty CBOR map (0xa0). Read-only check. */
	uint8_t req[5] = { 0x0e, 0x22, 0x00, 0x00, 0xa0 };
	uint8_t rsp[512] = { 0 };
	struct qcom_qseecom_send s = {
		.app_id = app_id,
		.req_len = sizeof(req),
		.rsp_len = sizeof(rsp),
		.req_ptr = (uintptr_t)req,
		.rsp_ptr = (uintptr_t)rsp,
	};
	int rc = ioctl(fd, QCOM_QSEECOM_IOC_SEND, &s);
	int saved = errno;
	close(fd);
	if (rc < 0) {
		fprintf(stderr, "SEND 0x%x failed: errno=%d (%s)\n",
			KM_CMD_GET_HMAC_SP, saved, strerror(saved));
		erase(rsp, sizeof(rsp));
		return 1;
	}
	int32_t st = (int32_t)le32_get(rsp + 0);
	uint32_t cbor_len = le32_get(rsp + 4);
	uint8_t first = cbor_len ? rsp[8] : 0;
	/* Metadata only; never print seed or nonce bytes. */
	printf("GET_HMAC_SHARING_PARAMS(0x220e) status=%d cbor_len=%u first_byte=0x%02x\n",
	       st, cbor_len, first);
	erase(rsp, sizeof(rsp));
	return st == 0 ? 0 : 1;
}

static void usage(const char *prog)
{
	fprintf(stderr, "Usage: %s <lookup|auth-key-check [256|960]|hmac-params>\n", prog);
}

int main(int argc, char **argv)
{
	if (argc < 2 || !strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
		usage(argv[0]);
		return argc < 2 ? 2 : 0;
	}
	if (!strcmp(argv[1], "lookup") && argc == 2)
		return cmd_lookup();
	if (!strcmp(argv[1], "auth-key-check") && (argc == 2 || argc == 3)) {
		size_t cap = argc == 3 ? (size_t)strtoul(argv[2], NULL, 10) : 256u;
		return cmd_auth_key_check(cap);
	}
	if (!strcmp(argv[1], "hmac-params") && argc == 2)
		return cmd_hmac_params_probe();
	usage(argv[0]);
	return 2;
}
