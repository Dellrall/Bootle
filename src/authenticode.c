/**
 * @file authenticode.c
 * @brief Authenticode (PKCS#7 SignedData in the PE certificate table) verification via libcrypto.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "bin_io.h"
#include "uefi_analyzer.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define WIN_CERT_TYPE_PKCS_SIGNED_DATA 0x0002
#define AUTHENTICODE_MAX_SIGS 8 // a bound for hostile tables; real images carry one or two
#define SPC_INDIRECT_DATA_OID "1.3.6.1.4.1.311.2.1.4"
#define SPC_NESTED_SIGNATURE_OID "1.3.6.1.4.1.311.2.4.1"
#define CTL_OID "1.3.6.1.4.1.311.10.1" // szOID_CTL: the content of a Windows security catalog

#include "ms_roots.inc"

/* The signer chains to one of the DER roots. Expiry is ignored: boot files outlive their signing certificates. */
static bool signer_chains(PKCS7 *p7, const unsigned char *const *roots, const size_t *lens, size_t n) {
    STACK_OF(X509) *signers = PKCS7_get0_signers(p7, NULL, 0);
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    bool ok = false;
    if (signers && sk_X509_num(signers) == 1 && store && ctx) {
        for (size_t i = 0; i < n; i++) {
            const unsigned char *p = roots[i];
            X509 *c = d2i_X509(NULL, &p, (long)lens[i]);
            if (c) X509_STORE_add_cert(store, c);
            X509_free(c);
        }
        if (X509_STORE_CTX_init(ctx, store, sk_X509_value(signers, 0), p7->d.sign->cert) == 1) {
            X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_NO_CHECK_TIME);
            X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_ANY);
            ok = X509_verify_cert(ctx) == 1;
        }
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    sk_X509_free(signers);
    return ok;
}

static bool signer_is_microsoft(PKCS7 *p7) {
    static const unsigned char *const roots[] = { MicRooCerAut_2010_06_23_crt, MicRooCerAut2011_2011_03_22_crt,
                                                  MicrosoftRootCert_crt, MicCorThiParMarRoo_2010_10_05_crt,
                                                  MicRSADevicesRootCA2021_crt };
    const size_t lens[] = { MicRooCerAut_2010_06_23_crt_len, MicRooCerAut2011_2011_03_22_crt_len,
                            MicrosoftRootCert_crt_len, MicCorThiParMarRoo_2010_10_05_crt_len,
                            MicRSADevicesRootCA2021_crt_len };
    return signer_chains(p7, roots, lens, sizeof(roots) / sizeof(roots[0]));
}

static bool oid_is(const ASN1_OBJECT *obj, const char *dotted) {
    char txt[64];
    return obj && OBJ_obj2txt(txt, sizeof(txt), obj, 1) > 0 && strcmp(txt, dotted) == 0;
}

/* Read one DER header at *p within [*p, end); returns the content length or -1. Advances *p past the header.
 * *tag gets the universal tag number, or -1 for another class. */
static long der_tlv(const unsigned char **p, const unsigned char *end, int *tag) {
    long len;
    int t, cls;
    if (*p >= end) return -1;
    if (ASN1_get_object(p, &len, &t, &cls, end - *p) & 0x80) return -1;
    if (tag) *tag = cls == V_ASN1_UNIVERSAL ? t : -1;
    return len <= end - *p ? len : -1;
}

/* Signature integrity of a SignedData whose content has type oid: true when it verifies, with *body and *body_len the
 * signed bytes (the content without its outer SEQUENCE header). Trust in the signer is checked separately. */
static bool verify_content(PKCS7 *p7, const char *oid, const unsigned char **body, long *body_len) {
    if (!PKCS7_type_is_signed(p7) || !p7->d.sign || !p7->d.sign->contents) return false;
    PKCS7 *inner = p7->d.sign->contents;
    if (!oid_is(inner->type, oid) || !inner->d.other || inner->d.other->type != V_ASN1_SEQUENCE) return false;
    const ASN1_STRING *seq = inner->d.other->value.sequence;
    const unsigned char *p = ASN1_STRING_get0_data(seq), *end = p + ASN1_STRING_length(seq);
    *body_len = der_tlv(&p, end, NULL);
    if (*body_len < 0 || *body_len > INT_MAX) return false;
    *body = p;
    BIO *mem = BIO_new_mem_buf(p, (int)*body_len);
    // PKCS7_verify copies a memory BIO into one it leaks when PKCS7_dataInit fails; a filter on top skips that copy.
    BIO *buf_f = mem ? BIO_new(BIO_f_buffer()) : NULL;
    BIO *in = buf_f ? BIO_push(buf_f, mem) : NULL;
    if (!in) BIO_free(mem);
    bool ok = in && PKCS7_verify(p7, NULL, NULL, in, NULL, PKCS7_NOVERIFY | PKCS7_BINARY) == 1;
    BIO_free_all(in);
    return ok;
}

/* SpcIndirectDataContent body in [p, end): 1 with the SHA-256 image digest in out, 0 for another digest, -1 when
 * malformed. */
static int spc_digest(const unsigned char *p, const unsigned char *end, unsigned char out[32]) {
    long skip = der_tlv(&p, end, NULL);        // SpcAttributeTypeAndOptionalValue
    if (skip < 0) return -1;
    p += skip;
    if (der_tlv(&p, end, NULL) < 0) return -1; // DigestInfo
    X509_ALGOR *alg = d2i_X509_ALGOR(NULL, &p, end - p);
    ASN1_OCTET_STRING *digest = alg ? d2i_ASN1_OCTET_STRING(NULL, &p, end - p) : NULL;
    int r = -1;
    if (digest) {
        const ASN1_OBJECT *alg_oid;
        X509_ALGOR_get0(&alg_oid, NULL, NULL, alg);
        r = OBJ_obj2nid(alg_oid) == NID_sha256 && ASN1_STRING_length(digest) == 32;
        if (r) memcpy(out, ASN1_STRING_get0_data(digest), 32);
    }
    ASN1_OCTET_STRING_free(digest);
    X509_ALGOR_free(alg);
    return r;
}

/* Find the signed SpcIndirectDataContent body and the DigestInfo inside it. */
static authenticode_state_t check_p7(PKCS7 *p7, const pe_efi_info_t *info) {
    const unsigned char *body;
    long body_len;
    // NOVERIFY: integrity of the signature only; trust in the signer is the db audit's job.
    if (!verify_content(p7, SPC_INDIRECT_DATA_OID, &body, &body_len)) return AUTHENTICODE_INVALID;
    unsigned char d[32];
    int r = spc_digest(body, body + body_len, d);
    if (r < 0) return AUTHENTICODE_INVALID;
    if (r == 0) return AUTHENTICODE_UNSUPPORTED; // shortcut: SHA-1/SHA-384 signed images are not re-hashed; add if seen in the wild
    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", d[i]);
    return strcasecmp(hex, info->authenticode_sha256) == 0 ? AUTHENTICODE_VALID : AUTHENTICODE_HASH_MISMATCH;
}

/* Calls fn on each signature: every PKCS#7 WIN_CERTIFICATE (entries are 8-byte aligned) and the signatures nested
 * in it (signtool's dual signing puts SHA-256 there under a SHA-1 one). A PKCS#7 entry that does not decode is passed
 * as NULL; other certificate types are skipped. Stops when fn returns true, after AUTHENTICODE_MAX_SIGS signatures,
 * or at the end of the table, which the parser bounds-checked. */
static void each_sig(const uint8_t *buf, const pe_efi_info_t *info, bool (*fn)(PKCS7 *p7, void *user), void *user) {
    if (!info->has_authenticode) return;
    int sigs = 0;
    for (uint32_t off = 0; info->cert_table_size - off >= 8 && sigs < AUTHENTICODE_MAX_SIGS;) {
        const uint8_t *wc = buf + info->cert_table_rva + off;
        uint32_t dw_len = rd32_le(wc);
        uint16_t cert_type = (uint16_t)(wc[6] | (wc[7] << 8));
        if (dw_len < 8 || dw_len > info->cert_table_size - off) return;
        uint32_t step = (dw_len + 7u) & ~7u;
        off = step < dw_len || step > info->cert_table_size - off ? info->cert_table_size : off + step;
        if (cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA) continue;
        const unsigned char *der = wc + 8;
        PKCS7 *p7 = d2i_PKCS7(NULL, &der, (long)(dw_len - 8));
        sigs++;
        bool stop = fn(p7, user);
        STACK_OF(PKCS7_SIGNER_INFO) *sis = p7 && PKCS7_type_is_signed(p7) ? PKCS7_get_signer_info(p7) : NULL;
        for (int i = 0; !stop && i < sk_PKCS7_SIGNER_INFO_num(sis); i++) {
            STACK_OF(X509_ATTRIBUTE) *attrs = sk_PKCS7_SIGNER_INFO_value(sis, i)->unauth_attr;
            for (int a = 0; !stop && a < sk_X509_ATTRIBUTE_num(attrs); a++) {
                X509_ATTRIBUTE *attr = sk_X509_ATTRIBUTE_value(attrs, a);
                if (!oid_is(X509_ATTRIBUTE_get0_object(attr), SPC_NESTED_SIGNATURE_OID)) continue;
                for (int v = 0; !stop && v < X509_ATTRIBUTE_count(attr) && sigs < AUTHENTICODE_MAX_SIGS; v++) {
                    const ASN1_TYPE *t = X509_ATTRIBUTE_get0_type(attr, v);
                    if (!t || t->type != V_ASN1_SEQUENCE) continue;
                    const unsigned char *nd = ASN1_STRING_get0_data(t->value.sequence);
                    PKCS7 *nested = d2i_PKCS7(NULL, &nd, ASN1_STRING_length(t->value.sequence));
                    sigs++;
                    stop = fn(nested, user);
                    PKCS7_free(nested);
                }
            }
        }
        PKCS7_free(p7);
        if (stop) return;
    }
}

typedef struct {
    const pe_efi_info_t *info;
    const unsigned char *ca;
    size_t ca_len;
    bool ok;
} chains_ctx_t;

static bool sig_chains(PKCS7 *p7, void *user) {
    chains_ctx_t *c = user;
    const unsigned char *const roots[] = { c->ca };
    c->ok = p7 && check_p7(p7, c->info) == AUTHENTICODE_VALID && signer_chains(p7, roots, &c->ca_len, 1);
    return c->ok;
}

// Shim tries every signature: Fedora signs grub with its 2025 CA first and its 2020 CA (the one in shim) second.
bool authenticode_chains_to(const uint8_t *buf, size_t len, const pe_efi_info_t *info, const uint8_t *ca_der,
                            size_t ca_len) {
    (void)len;
    if (!buf || !info || !ca_der || info->authenticode_state != AUTHENTICODE_VALID) return false;
    chains_ctx_t c = { info, ca_der, ca_len, false };
    each_sig(buf, info, sig_chains, &c);
    ERR_clear_error();
    return c.ok;
}

/* Outcomes other than VALID by weight: a mismatch is tamper evidence, a broken entry next, then a digest not checked. */
static int state_rank(authenticode_state_t s) {
    return s == AUTHENTICODE_HASH_MISMATCH ? 3 : s == AUTHENTICODE_INVALID ? 2 : s == AUTHENTICODE_UNSUPPORTED ? 1 : 0;
}

typedef struct {
    const pe_efi_info_t *info;
    authenticode_state_t worst; // highest state_rank among signatures that are not VALID
    bool valid, microsoft;
} verify_ctx_t;

static bool sig_verify(PKCS7 *p7, void *user) {
    verify_ctx_t *c = user;
    authenticode_state_t s = p7 ? check_p7(p7, c->info) : AUTHENTICODE_INVALID;
    if (s == AUTHENTICODE_VALID) {
        c->valid = true;
        c->microsoft = c->microsoft || signer_is_microsoft(p7);
    } else if (state_rank(s) > state_rank(c->worst)) {
        c->worst = s;
    }
    return false;
}

// One verifying signature makes the image VALID, so a stale or SHA-1 extra signature does not taint it. Every real
// signature covers the same image hash: one that verifies over another digest means the image was patched and a
// signature appended, so a mismatch outranks VALID.
void authenticode_verify(const uint8_t *buf, size_t len, pe_efi_info_t *info) {
    if (!buf || !info) return;
    info->authenticode_state = AUTHENTICODE_NONE;
    info->authenticode_microsoft = false;
    if (!info->has_authenticode) return;
    (void)len;

    verify_ctx_t c = { info, AUTHENTICODE_NONE, false, false };
    each_sig(buf, info, sig_verify, &c);
    if (c.worst == AUTHENTICODE_HASH_MISMATCH || !c.valid)
        info->authenticode_state = c.worst != AUTHENTICODE_NONE ? c.worst : AUTHENTICODE_INVALID; // no PKCS#7 entry
    else
        info->authenticode_state = AUTHENTICODE_VALID;
    info->authenticode_microsoft = info->authenticode_state == AUTHENTICODE_VALID && c.microsoft;
    ERR_clear_error();
}

/* Printable ASCII of one name entry as "<key>=<value>", other bytes as '?'; false when the entry is absent. */
static bool name_entry(const X509_NAME *name, int nid, const char *key, char *out, size_t out_len) {
    int i = X509_NAME_get_index_by_NID(name, nid, -1);
    const ASN1_STRING *v = i >= 0 ? X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, i)) : NULL;
    if (!v) return false;
    const unsigned char *d = ASN1_STRING_get0_data(v);
    int n = ASN1_STRING_length(v), p = snprintf(out, out_len, "%s=", key);
    for (int k = 0; k < n && p >= 0 && (size_t)p + 1 < out_len; k++, p++) out[p] = d[k] >= 0x20 && d[k] < 0x7f ? (char)d[k] : '?';
    if (p >= 0 && (size_t)p < out_len) out[p] = '\0';
    return true;
}

typedef struct {
    char *out;
    size_t len;
} signer_ctx_t;

static bool sig_signer(PKCS7 *p7, void *user) {
    signer_ctx_t *c = user;
    STACK_OF(X509) *signers = p7 && PKCS7_type_is_signed(p7) && p7->d.sign ? PKCS7_get0_signers(p7, NULL, 0) : NULL;
    X509 *cert = sk_X509_num(signers) > 0 ? sk_X509_value(signers, 0) : NULL;
    const X509_NAME *name = cert ? X509_get_subject_name(cert) : NULL;
    bool found = name && (name_entry(name, NID_commonName, "CN", c->out, c->len) ||
                          name_entry(name, NID_organizationName, "O", c->out, c->len));
    sk_X509_free(signers);
    return found;
}

void authenticode_signer(const uint8_t *table, size_t len, char *out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = '\0';
    if (!table || len < 8 || len > UINT32_MAX) return;
    pe_efi_info_t info = { 0 };
    info.has_authenticode = true;
    info.cert_table_size = (uint32_t)len; // cert_table_rva 0: table is the certificate table itself
    signer_ctx_t c = { out, out_len };
    each_sig(table, &info, sig_signer, &c);
    ERR_clear_error();
}

/* One TrustedSubject {subjectIdentifier OCTET STRING, SET OF Attribute} in [p, end): appends the SHA-256 digest of
 * its SpcIndirectDataContent attribute to out[n] while n < max. Returns the new n. */
static int subject_hash(const unsigned char *p, const unsigned char *end, uint8_t (*out)[32], int n, int max) {
    int tag;
    long l = der_tlv(&p, end, &tag);
    if (l < 0 || tag != V_ASN1_OCTET_STRING) return n;
    p += l;
    l = der_tlv(&p, end, &tag);
    if (l < 0 || tag != V_ASN1_SET) return n;
    end = p + l;
    while (p < end && n < max) {
        l = der_tlv(&p, end, &tag);                         // Attribute {type, SET OF value}
        if (l < 0 || tag != V_ASN1_SEQUENCE) return n;
        const unsigned char *q = p, *aend = p + l;
        p = aend;
        ASN1_OBJECT *type = d2i_ASN1_OBJECT(NULL, &q, aend - q);
        bool spc = oid_is(type, SPC_INDIRECT_DATA_OID);
        ASN1_OBJECT_free(type);
        if (!spc || der_tlv(&q, aend, &tag) < 0 || tag != V_ASN1_SET) continue;
        l = der_tlv(&q, aend, &tag);                        // the SpcIndirectDataContent
        if (l >= 0 && tag == V_ASN1_SEQUENCE && spc_digest(q, q + l, out[n]) == 1) n++;
    }
    return n;
}

/* CertificateTrustList fields in [p, end). trustedSubjects is the field whose elements are SEQUENCEs; the other
 * SEQUENCE fields (subjectUsage, subjectAlgorithm) hold OIDs and yield nothing. Two fixed levels: no recursion. */
static int ctl_hashes(const unsigned char *p, const unsigned char *end, uint8_t (*out)[32], int max) {
    int n = 0, tag;
    while (p < end) {
        long l = der_tlv(&p, end, &tag);
        if (l < 0) return -1;
        const unsigned char *fend = p + l;
        for (const unsigned char *q = p; tag == V_ASN1_SEQUENCE && q < fend && n < max;) {
            int st;
            long sl = der_tlv(&q, fend, &st);
            if (sl < 0) return -1;
            if (st == V_ASN1_SEQUENCE) n = subject_hash(q, q + sl, out, n, max);
            q += sl;
        }
        p = fend;
    }
    return n;
}

int authenticode_catalog_hashes(const uint8_t *buf, size_t len, const uint8_t *ca_der, size_t ca_len,
                                uint8_t (*out)[32], int max) {
    if (!buf || (!out && max) || max < 0 || len > LONG_MAX) return -1;
    const unsigned char *p = buf, *body;
    long body_len;
    PKCS7 *p7 = d2i_PKCS7(NULL, &p, (long)len);
    int n = -1;
    if (p7 && verify_content(p7, CTL_OID, &body, &body_len) &&
        (ca_der ? signer_chains(p7, &ca_der, &ca_len, 1) : signer_is_microsoft(p7)))
        n = ctl_hashes(body, body + body_len, out, max);
    PKCS7_free(p7);
    ERR_clear_error();
    return n;
}
