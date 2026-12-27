/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Derived from Phonewave. Copyright (c) 2026 Phonewave contributors.
 * See LICENSES/Phonewave-MIT.txt for the upstream project notice. */
/* Wire packet layout for the Goodix GF3626ZS1 (Milan-F) capacitive fingerprint
 * TA (gfpho.mdt + gfpho.b00..b07) on Qualcomm SM7150 QSEECOM (/dev/qseecom_app).
 *
 * Adapted from phonewave's gf3626/gf3626-packets.h (Microtrust Beanpod) using
 * offsets verified against Xiaomi phoenix CN 14.0.3.0 libgf_ca.so / libgf_hal.so
 * and live non-enrollment probes on Xiaomi Redmi K30 4G. */
#ifndef GF3626_QSEECOM_PACKETS_H
#define GF3626_QSEECOM_PACKETS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* QSEECOM command framing verified from libgf_ca.so (gf_ca_invoke_command):
 *   req (0x80 bytes):
 *     0x00: u32 data_phys      (patched by QCOM_QSEECOM_IOC_SEND_DATA, data_offset=0)
 *     0x08: u32 seq
 *     0x0c: u32 target         (1 = GF_TARGET_HAL, verified in gf_hal_invoke_command)
 *     0x10: u64 timestamp_ms
 *     0x18: u32 ta_buf_size    (4096)
 *     0x20: u32 cmd_id
 *     0x24: u32 data_len       (logical payload length)
 *   rsp (0x40 bytes):
 *     0x00: s32 status         (0 = GF_SUCCESS)
 *     0x04: u32 out_len
 *   side buffer length: (((data_len + 0x2f) & ~0xf) + 0x3f) & ~0x3f
 */
#define GF_QSEE_REQ_SIZE		0x80u
#define GF_QSEE_RSP_SIZE		0x40u
#define GF_QSEE_TA_BUF_SIZE		4096u
#define GF_TA_HDR_SIZE			0x60u
#define GF_TARGET_HAL			1u
#define GF_TARGET_KM_HMAC		2u
#define GF_CMD_SET_HMAC_KEY		0x6du	/* 109: forward raw 256B keymaster64 0x205 rsp */
#define GF_KM_CMD_GET_AUTH_TOKEN_KEY	0x205u
#define GF_HW_AUTH_FINGERPRINT		2u
#define GF_KM_AUTH_KEY_RSP_SIZE		0x100u
#define GF_NATIVE_GROUP			941003u

/* Goodix Milan TA command IDs (1:1 match with phoenix libgf_hal.so) */
#define GF_CMD_DETECT_SENSOR		0x3e8u	/* 1000 */
#define GF_CMD_INIT			0x3e9u	/* 1001 */
#define GF_CMD_EXIT			0x3eau	/* 1002 */
#define GF_CMD_INIT_FINISHED		0x3edu	/* 1005 */
#define GF_CMD_PRE_ENROLL		0x3eeu	/* 1006 */
#define GF_CMD_ENROLL			0x3efu	/* 1007 */
#define GF_CMD_POST_ENROLL		0x3f0u	/* 1008 */
#define GF_CMD_CANCEL			0x3f1u	/* 1009 */
#define GF_CMD_AUTHENTICATE		0x3f2u	/* 1010 */
#define GF_CMD_GET_AUTH_ID		0x3f3u	/* 1011 */
#define GF_CMD_SAVE			0x3f4u	/* 1012 */
#define GF_CMD_REMOVE			0x3f5u	/* 1013 */
#define GF_CMD_SET_ACTIVE_GROUP		0x3f6u	/* 1014 */
#define GF_CMD_ENUMERATE		0x3f7u	/* 1015 */
#define GF_CMD_IRQ			0x3f8u	/* 1016 */
#define GF_CMD_SCREEN_ON		0x3f9u	/* 1017 */
#define GF_CMD_SCREEN_OFF		0x3fau	/* 1018 */

/* Payload sizes verified against phoenix libgf_hal.so */
#define GF_LEN_DETECT_SENSOR		0x238u
#define GF_LEN_INIT			0x158u
#define GF_LEN_EXIT			0x60u
#define GF_LEN_INIT_FINISHED		0x64u
#define GF_LEN_PRE_ENROLL		0x68u
#define GF_LEN_ENROLL			0xb0u
#define GF_LEN_POST_ENROLL		0x60u
#define GF_LEN_CANCEL			0x64u
#define GF_LEN_AUTHENTICATE		0x78u
#define GF_LEN_GET_AUTH_ID		0x68u
#define GF_LEN_SAVE			0x6cu
#define GF_LEN_REMOVE			0xc0u
#define GF_LEN_SET_ACTIVE_GROUP		0x64u
#define GF_LEN_ENUMERATE		0xb4u
/* CRITICAL phoenix difference vs tb373fu (0xd020):
 * hal_milan_an_series_irq allocates 0x4ffa0 bytes (327,584 bytes, ~320 KiB).
 * Requires QCOM_QSEECOM_MAX_SEND_BUF >= 512 KiB in kernel qcom_qseecom.h. */
#define GF_LEN_IRQ			0x4ffa0u

/* Chip identifier reported at GF_DETECT_CFG_OFF on phoenix */
#define GF_DETECT_CFG_OFF		0x60u
#define GF_CHIP_GF3626ZS1		0x2bu	/* 43 */

/* SET_ACTIVE_GROUP payload */
#define GF_GROUP_GID_OFF		0x60u

/* ENUMERATE payload */
#define GF_ENUM_SIZE_OFF		0x60u
#define GF_ENUM_GIDS_OFF		0x64u
#define GF_ENUM_FIDS_OFF		0x8cu
#define GF_MAX_TEMPLATES		10u

/* ENROLL payload */
#define GF_ENROLL_GID_OFF		0x60u
#define GF_ENROLL_FLAG_OFF		0x68u
#define GF_ENROLL_HAT_OFF		0x6au
#define GF_HAT_SIZE			69u

/* AUTHENTICATE payload */
#define GF_AUTH_GID_OFF			0x60u
#define GF_AUTH_OP_ID_OFF		0x68u
#define GF_AUTH_FILTER_OFF		0x70u

/* IRQ payload (0x4ffa0 bytes):
 *   Front header (verified in hal_milan_an_series_irq):
 *     0x60: u32 irq_type
 *     0x64: u32 operation
 *     0x84: u32 nav_result (when op==6 && irq_type==2)
 *   Tail control block (x23/x25 = buf + 0x4fcc0, size 0x2e0; x20 = x25 + 0x8c):
 *     0x4fcc0 (tail + 0x000): u32 gid           (verified in enroll/auth_success)
 *     0x4fcc4 (tail + 0x004): u32 fid           (verified in enroll/auth_success)
 *     0x4fcc8 (tail + 0x008): u16 samples_rem   (verified in enroll_success)
 *     0x4fcd0 (tail + 0x010): u8  update_flag   (verified in auth_success)
 *     0x4fd4c (x20  + 0x000): u8  0
 *     0x4fd65 (x20  + 0x019): u32 0x02000000 (magic)
 *     0x4fd69 (x20  + 0x01d): u64 0
 *     0x4fd94 (x20  + 0x048): u32 0x200 (buf_limit)
 *     0x4ff98 (tail + 0x2d8): u32 rw_spi_flag
 *     0x4ff9c (tail + 0x2dc / x20 + 0x250): u32 step (init = 1)
 */
#define GF_IRQ_TYPE_OFF			0x60u
#define GF_IRQ_OP_OFF			0x64u
#define GF_IRQ_TAIL_OFF			0x4fcc0u
#define GF_IRQ_GID_OFF			(GF_IRQ_TAIL_OFF + 0x00u)
#define GF_IRQ_FID_OFF			(GF_IRQ_TAIL_OFF + 0x04u)
#define GF_IRQ_SAMPLES_REM_OFF		(GF_IRQ_TAIL_OFF + 0x08u)
#define GF_IRQ_UPDATE_FLAG_OFF		(GF_IRQ_TAIL_OFF + 0x10u)
#define GF_IRQ_HDR_OFF			(GF_IRQ_TAIL_OFF + 0x8cu)
#define GF_IRQ_MAGIC_OFF		(GF_IRQ_HDR_OFF + 0x19u)
#define GF_IRQ_ZERO64_OFF		(GF_IRQ_HDR_OFF + 0x1du)
#define GF_IRQ_BUF_LIMIT_OFF		(GF_IRQ_HDR_OFF + 0x48u)
#define GF_IRQ_RW_SPI_OFF		(GF_IRQ_TAIL_OFF + 0x2d8u)
#define GF_IRQ_STEP_OFF			(GF_IRQ_TAIL_OFF + 0x2dcu)
#define GF_IRQ_MAGIC_VAL		0x02000000u

/* IRQ type bits */
#define GF_IRQ_FINGER_DOWN_MASK		(1u << 1)
#define GF_IRQ_FINGER_UP_MASK		(1u << 2)
#define GF_IRQ_IMAGE_MASK		(1u << 7)
#define GF_IRQ_RESET_MASK		((1u << 11) | (1u << 16) | (1u << 18))

/* Goodix TA status codes */
#define GF_SUCCESS			0u
#define GF_ERROR_NOT_MATCH		1006u
#define GF_ERROR_CANCELED		1007u
#define GF_ERROR_TIMEOUT		1008u
#define GF_ERROR_PREPROCESS_FAILED	1009u
#define GF_ERROR_ACQUIRED_PARTIAL	1011u
#define GF_ERROR_ACQUIRED_IMAGER_DIRTY	1012u
#define GF_ERROR_DUPLICATE_FINGER	1013u
#define GF_ERROR_DUPLICATE_AREA		1045u
#define GF_ERROR_INVALID_FINGER_PRESS	1052u
#define GF_ERROR_SENSOR_NOT_AVAILABLE	1062u
#define GF_ERROR_MATCH_FAIL_AND_RETRY	1064u
#define GF_ERROR_FINGER_NOT_LEAVE	1065u
#define GF_ERROR_NO_GROUP_ID		1088u
#define GF_ERROR_TOO_FAST		1094u
#define GF_ERROR_ALGO_DIRTY_FINGER	1101u
#define GF_ERROR_PREPROCESS_RETRY	1102u
#define GF_ERROR_CRC_RETRY		1103u
#define GF_ERROR_NEED_RESET		1107u
#define GF_ERROR_ALGO_PALM_DETECT	1110u
#define GF_ERROR_TOO_SLOW		1117u
#define GF_ERROR_ALGO_FAKE		1119u

static inline void gf_put32(uint8_t *p, uint32_t v)
{
	memcpy(p, &v, 4);
}

static inline void gf_put64(uint8_t *p, uint64_t v)
{
	memcpy(p, &v, 8);
}

static inline uint16_t gf_get16(const uint8_t *p)
{
	uint16_t v;
	memcpy(&v, p, 2);
	return v;
}

static inline uint32_t gf_get32(const uint8_t *p)
{
	uint32_t v;
	memcpy(&v, p, 4);
	return v;
}

static inline uint64_t gf_get64(const uint8_t *p)
{
	uint64_t v;
	memcpy(&v, p, 8);
	return v;
}

static inline uint32_t gf_qsee_side_len(uint32_t data_len)
{
	return (((data_len + 0x2fu) & ~0xfu) + 0x3fu) & ~0x3fu;
}

static inline void gf_qsee_encode_req(uint8_t req[GF_QSEE_REQ_SIZE],
				      uint32_t seq, uint32_t target,
				      uint64_t ts_ms, uint32_t cmd_id,
				      uint32_t data_len)
{
	memset(req, 0, GF_QSEE_REQ_SIZE);
	gf_put32(req + 0x08, seq);
	gf_put32(req + 0x0c, target);
	gf_put64(req + 0x10, ts_ms);
	gf_put32(req + 0x18, GF_QSEE_TA_BUF_SIZE);
	gf_put32(req + 0x20, cmd_id);
	gf_put32(req + 0x24, data_len);
}

static inline int32_t gf_qsee_decode_status(const uint8_t rsp[GF_QSEE_RSP_SIZE])
{
	int32_t st;
	memcpy(&st, rsp, 4);
	return st;
}

static inline void gf_build_set_active_group(uint8_t out[GF_LEN_SET_ACTIVE_GROUP],
					     uint32_t gid)
{
	memset(out, 0, GF_LEN_SET_ACTIVE_GROUP);
	gf_put32(out + GF_GROUP_GID_OFF, gid);
}

static inline void gf_build_enroll(uint8_t out[GF_LEN_ENROLL], uint32_t gid,
				   const uint8_t hat[GF_HAT_SIZE])
{
	memset(out, 0, GF_LEN_ENROLL);
	gf_put32(out + GF_ENROLL_GID_OFF, gid);
	memcpy(out + GF_ENROLL_HAT_OFF, hat, GF_HAT_SIZE);
}

static inline void gf_build_authenticate(uint8_t out[GF_LEN_AUTHENTICATE],
					 uint32_t gid, uint64_t op_id)
{
	memset(out, 0, GF_LEN_AUTHENTICATE);
	gf_put32(out + GF_AUTH_GID_OFF, gid);
	gf_put64(out + GF_AUTH_OP_ID_OFF, op_id);
}

static inline void gf_build_irq(uint8_t out[GF_LEN_IRQ])
{
	memset(out, 0, GF_LEN_IRQ);
	gf_put32(out + GF_IRQ_MAGIC_OFF, GF_IRQ_MAGIC_VAL);
	gf_put64(out + GF_IRQ_ZERO64_OFF, 0u);
	gf_put32(out + GF_IRQ_BUF_LIMIT_OFF, 0x200u);
	gf_put32(out + GF_IRQ_STEP_OFF, 1u);
}

static inline uint32_t gf_parse_enumerate(const uint8_t buf[GF_LEN_ENUMERATE],
					  uint32_t fids_out[GF_MAX_TEMPLATES])
{
	uint32_t n = gf_get32(buf + GF_ENUM_SIZE_OFF);
	uint32_t out = 0;

	if (n > GF_MAX_TEMPLATES)
		n = GF_MAX_TEMPLATES;
	for (uint32_t i = 0; i < n; i++) {
		uint32_t fid = gf_get32(buf + GF_ENUM_FIDS_OFF + i * 4u);
		if (fid != 0)
			fids_out[out++] = fid;
	}
	return out;
}

static inline bool gf_is_retryable_status(uint32_t st)
{
	switch (st) {
	case GF_ERROR_PREPROCESS_FAILED:
	case GF_ERROR_ACQUIRED_PARTIAL:
	case GF_ERROR_ACQUIRED_IMAGER_DIRTY:
	case GF_ERROR_DUPLICATE_FINGER:
	case GF_ERROR_DUPLICATE_AREA:
	case GF_ERROR_INVALID_FINGER_PRESS:
	case GF_ERROR_FINGER_NOT_LEAVE:
	case GF_ERROR_TOO_FAST:
	case GF_ERROR_ALGO_DIRTY_FINGER:
	case GF_ERROR_PREPROCESS_RETRY:
	case GF_ERROR_CRC_RETRY:
	case GF_ERROR_ALGO_PALM_DETECT:
	case GF_ERROR_TOO_SLOW:
	case GF_ERROR_ALGO_FAKE:
		return true;
	default:
		return false;
	}
}

#endif /* GF3626_QSEECOM_PACKETS_H */
