/**
 * @file pe_fixture.h
 * @brief Synthetic PE images for tests and the zoo: unsigned, garbage-signed, or really Authenticode-signed.
 */
#ifndef BOOTLE_PE_FIXTURE_H
#define BOOTLE_PE_FIXTURE_H

#include "uefi_analyzer.h"

#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Build a 0x300-byte image (headers 0x200 + one 0x100 section); with_cert appends a 0x80 cert table at 0x300. */
static size_t build_pe(uint8_t *b, size_t cap, bool pe32_plus, bool with_cert) {
    memset(b, 0, cap);
    b[0] = 'M'; b[1] = 'Z'; b[0x3C] = 0x80;
    b[0x80] = 'P'; b[0x81] = 'E';
    size_t coff = 0x84, opt = coff + 20;
    b[coff] = 0x64; b[coff + 1] = 0x86;
    b[coff + 2] = 1;                               // NumberOfSections
    b[coff + 16] = pe32_plus ? 0xF0 : 0xE0;        // SizeOfOptionalHeader
    b[opt] = 0x0b; b[opt + 1] = pe32_plus ? 0x02 : 0x01;
    b[opt + 60] = 0x00; b[opt + 61] = 0x02;        // SizeOfHeaders = 0x200
    b[opt + 64] = 0x11; b[opt + 65] = 0x22;        // CheckSum
    b[opt + 68] = 10;
    b[opt + (pe32_plus ? 108 : 92)] = 16;          // NumberOfRvaAndSizes
    size_t sect = opt + (pe32_plus ? 0xF0 : 0xE0);
    b[sect + 17] = 0x01;                           // SizeOfRawData = 0x100
    b[sect + 21] = 0x02;                           // PointerToRawData = 0x200
    for (size_t i = 0x200; i < 0x300; i++) b[i] = (uint8_t)i;
    if (!with_cert) return 0x300;
    size_t dir = opt + (pe32_plus ? 112 : 96) + 32;
    b[dir + 1] = 0x03;                             // cert table at file offset 0x300
    b[dir + 4] = 0x80;
    memset(b + 0x300, 0xC5, 0x80);
    return 0x380;
}

/* A self-signed certificate for key, valid for an hour. */
static X509 *fixture_cert(EVP_PKEY *key) {
    X509 *cert = X509_new();
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC, (const unsigned char *)"Bootle Test", -1, -1, 0);
    X509_set_issuer_name(cert, X509_get_subject_name(cert));
    X509_set_pubkey(cert, key);
    X509_sign(cert, key, EVP_sha256());
    return cert;
}

/* Sign build_pe's unsigned image the way signtool/sbsign does: SpcIndirectDataContent with the Authenticode
 * digest, PKCS#7 SignedData by key/cert, appended as a WIN_CERTIFICATE. sha1 puts a SHA-1 DigestInfo there (left
 * zero: bootle does not re-hash SHA-1) instead of the SHA-256 one; nested (a DER PKCS#7) is added the way signtool
 * dual-signs, as an spcNestedSignature unauthenticated attribute. */
static size_t sign_pe_ex(uint8_t *b, size_t cap, EVP_PKEY *key, X509 *cert, bool sha1, const uint8_t *nested,
                         size_t nested_len) {
    size_t len = build_pe(b, cap, true, false);
    pe_efi_info_t info;
    if (uefi_parse_pe_buffer(b, len, &info) != BOOTLE_OK) return 0;
    static const uint8_t spc_pe[] = { 0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f };
    static const uint8_t alg256[] = { 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00 };
    static const uint8_t alg1[] = { 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00 };
    const uint8_t *alg = sha1 ? alg1 : alg256;
    size_t alg_len = sha1 ? sizeof(alg1) : sizeof(alg256), dlen = sha1 ? 20 : 32, di_len = alg_len + 2 + dlen;
    uint8_t idc[2 + sizeof(spc_pe) + 2 + sizeof(alg256) + 2 + 32] = { 0 };
    size_t n = 0;
    idc[n++] = 0x30; idc[n++] = (uint8_t)(sizeof(spc_pe) + 2 + di_len);  // SpcIndirectDataContent
    memcpy(idc + n, spc_pe, sizeof(spc_pe)); n += sizeof(spc_pe);               // SPC_PE_IMAGE_DATA
    idc[n++] = 0x30; idc[n++] = (uint8_t)di_len;                       // DigestInfo
    memcpy(idc + n, alg, alg_len); n += alg_len;
    idc[n++] = 0x04; idc[n++] = (uint8_t)dlen;
    for (size_t i = 0; i < dlen && !sha1; i++) {
        unsigned v;
        sscanf(info.authenticode_sha256 + i * 2, "%2x", &v);
        idc[n + i] = (uint8_t)v;
    }
    n += dlen;

    PKCS7 *p7 = PKCS7_new(), *inner = PKCS7_new();
    PKCS7_set_type(p7, NID_pkcs7_signed);
    PKCS7_SIGNER_INFO *si = PKCS7_add_signature(p7, cert, key, EVP_sha256());
    PKCS7_add_certificate(p7, cert);
    ASN1_OBJECT *spc = OBJ_txt2obj("1.3.6.1.4.1.311.2.1.4", 1);
    PKCS7_add_attrib_content_type(si, OBJ_dup(spc));
    inner->type = spc;
    inner->d.other = ASN1_TYPE_new();
    ASN1_STRING *seq = ASN1_STRING_new();
    ASN1_STRING_set(seq, idc, (int)n);
    ASN1_TYPE_set(inner->d.other, V_ASN1_SEQUENCE, seq);
    PKCS7_set_content(p7, inner);
    BIO *bio = PKCS7_dataInit(p7, NULL);
    BIO_write(bio, idc + 2, (int)n - 2);       // signed bytes exclude the outer SEQUENCE header
    PKCS7_dataFinal(p7, bio);
    BIO_free_all(bio);
    if (nested) {
        ASN1_OBJECT *nest = OBJ_txt2obj("1.3.6.1.4.1.311.2.4.1", 1);
        X509at_add1_attr_by_OBJ(&si->unauth_attr, nest, V_ASN1_SEQUENCE, nested, (int)nested_len);
        ASN1_OBJECT_free(nest);
    }

    unsigned char *der = NULL;
    int der_len = i2d_PKCS7(p7, &der);
    size_t wc_len = 8 + (size_t)der_len, table = (wc_len + 7) & ~(size_t)7;
    if (der_len <= 0 || 0x300 + table > cap) table = 0;
    if (table) {
        uint8_t *wc = b + 0x300;
        memset(wc, 0, table);
        wc[0] = (uint8_t)wc_len; wc[1] = (uint8_t)(wc_len >> 8);
        wc[5] = 0x02;                              // WIN_CERT_REVISION_2_0
        wc[6] = 0x02;                              // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        memcpy(wc + 8, der, (size_t)der_len);
        size_t dir = 0x84 + 20 + 112 + 32;
        b[dir + 1] = 0x03;                         // cert table at file offset 0x300
        b[dir + 4] = (uint8_t)table; b[dir + 5] = (uint8_t)(table >> 8);
    }
    OPENSSL_free(der);
    PKCS7_free(p7);
    return table ? 0x300 + table : 0;
}

static size_t sign_pe_with(uint8_t *b, size_t cap, EVP_PKEY *key, X509 *cert) {
    return sign_pe_ex(b, cap, key, cert, false, NULL, 0);
}

/* signtool dual signing: a SHA-1 signature with the SHA-256 one nested in it. Inline: not every includer uses it. */
static inline size_t sign_pe_dual(uint8_t *b, size_t cap, EVP_PKEY *key, X509 *cert) {
    static uint8_t inner[0x1000];
    if (!sign_pe_with(inner, sizeof(inner), key, cert)) return 0;
    size_t der_len = ((size_t)inner[0x300] | ((size_t)inner[0x301] << 8)) - 8;
    return sign_pe_ex(b, cap, key, cert, true, inner + 0x308, der_len);
}

/* The same, by a throwaway self-signed key. */
static inline size_t sign_pe(uint8_t *b, size_t cap) {
    EVP_PKEY *key = EVP_RSA_gen(2048);
    X509 *cert = fixture_cert(key);
    size_t len = sign_pe_with(b, cap, key, cert);
    X509_free(cert);
    EVP_PKEY_free(key);
    return len;
}

/* DER tag-length-value of n content bytes at o (lengths up to 0xFFFF); returns its size. */
static inline size_t fixture_tlv(uint8_t *o, uint8_t tag, const uint8_t *c, size_t n) {
    size_t h = 0;
    o[h++] = tag;
    if (n < 0x80) o[h++] = (uint8_t)n;
    else if (n < 0x100) { o[h++] = 0x81; o[h++] = (uint8_t)n; }
    else { o[h++] = 0x82; o[h++] = (uint8_t)(n >> 8); o[h++] = (uint8_t)n; }
    memmove(o + h, c, n);
    return h + n;
}

/* A CTL (CertificateTrustList DER) the way makecat writes one: one member carrying an SpcIndirectDataContent with
 * the SHA-256 Authenticode hash. Into u[512]; returns its length. */
static inline size_t fixture_ctl(uint8_t u[512], const uint8_t hash[32]) {
    static const uint8_t usage[] = { 0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x01 };
    static const uint8_t list_id[] = { 0x04, 0x04, 'b', 'o', 'o', 't' };
    static const uint8_t updated[] = { 0x17, 0x0d, '2', '6', '1', '2', '0', '3', '0', '0', '0', '0', '0', '0', 'Z' };
    static const uint8_t member_alg[] = { 0x30, 0x0e, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c,
                                          0x01, 0x02, 0x05, 0x00 };
    static const uint8_t spc_oid[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04 };
    static const uint8_t spc_pe[] = { 0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f };
    static const uint8_t alg256[] = { 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00 };
    uint8_t t[512];
    size_t n = 0;
    memcpy(t, alg256, sizeof(alg256));
    n = sizeof(alg256) + fixture_tlv(t + sizeof(alg256), 0x04, hash, 32);
    n = fixture_tlv(u + sizeof(spc_pe), 0x30, t, n);                  // DigestInfo
    memcpy(u, spc_pe, sizeof(spc_pe));
    n = fixture_tlv(t, 0x30, u, sizeof(spc_pe) + n);                  // SpcIndirectDataContent
    n = fixture_tlv(u + sizeof(spc_oid), 0x31, t, n);                 // SET OF value
    memcpy(u, spc_oid, sizeof(spc_oid));
    n = fixture_tlv(t, 0x30, u, sizeof(spc_oid) + n);                 // Attribute
    n = fixture_tlv(u + 6, 0x31, t, n);                               // subjectAttributes
    memcpy(u, (const uint8_t[]){ 0x04, 0x04, 0xA1, 0xB2, 0xC3, 0xD4 }, 6); // subjectIdentifier
    n = fixture_tlv(t, 0x30, u, 6 + n);                               // TrustedSubject
    n = fixture_tlv(u, 0x30, t, n);                                   // trustedSubjects
    size_t f = 0;
    memcpy(t + f, usage, sizeof(usage)); f += sizeof(usage);
    memcpy(t + f, list_id, sizeof(list_id)); f += sizeof(list_id);
    memcpy(t + f, updated, sizeof(updated)); f += sizeof(updated);
    memcpy(t + f, member_alg, sizeof(member_alg)); f += sizeof(member_alg);
    memcpy(t + f, u, n); f += n;
    return fixture_tlv(u, 0x30, t, f);                                // CertificateTrustList
}

/* A Windows security catalog: PKCS#7 SignedData by key/cert over the n-byte CTL DER u. Into b; returns its length,
 * or 0 when u is not one TLV or the result does not fit. */
static inline size_t fixture_sign_ctl(uint8_t *b, size_t cap, EVP_PKEY *key, X509 *cert, const uint8_t *u, size_t n) {
    const unsigned char *p = u;
    long f;
    int tag, cls;
    if (n > INT_MAX || (ASN1_get_object(&p, &f, &tag, &cls, (long)n) & 0x80) || (size_t)(p - u) + (size_t)f != n)
        return 0;
    size_t hdr = (size_t)(p - u);
    PKCS7 *p7 = PKCS7_new(), *inner = PKCS7_new();
    PKCS7_set_type(p7, NID_pkcs7_signed);
    PKCS7_SIGNER_INFO *si = PKCS7_add_signature(p7, cert, key, EVP_sha256());
    PKCS7_add_certificate(p7, cert);
    ASN1_OBJECT *ctl = OBJ_txt2obj("1.3.6.1.4.1.311.10.1", 1);
    PKCS7_add_attrib_content_type(si, OBJ_dup(ctl));
    inner->type = ctl;
    inner->d.other = ASN1_TYPE_new();
    ASN1_STRING *seq = ASN1_STRING_new();
    ASN1_STRING_set(seq, u, (int)n);
    ASN1_TYPE_set(inner->d.other, V_ASN1_SEQUENCE, seq);
    PKCS7_set_content(p7, inner);
    BIO *bio = PKCS7_dataInit(p7, NULL);
    BIO_write(bio, u + hdr, (int)f);           // signed bytes exclude the outer SEQUENCE header
    PKCS7_dataFinal(p7, bio);
    BIO_free_all(bio);
    unsigned char *der = NULL;
    int der_len = i2d_PKCS7(p7, &der);
    size_t len = der_len > 0 && (size_t)der_len <= cap ? (size_t)der_len : 0;
    if (len) memcpy(b, der, len);
    OPENSSL_free(der);
    PKCS7_free(p7);
    return len;
}

static inline size_t fixture_catalog(uint8_t *b, size_t cap, EVP_PKEY *key, X509 *cert, const uint8_t hash[32]) {
    uint8_t u[512];
    return fixture_sign_ctl(b, cap, key, cert, u, fixture_ctl(u, hash));
}

#endif
