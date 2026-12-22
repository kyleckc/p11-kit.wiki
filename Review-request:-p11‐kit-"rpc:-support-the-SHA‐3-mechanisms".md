Welcome to the p11-kit wiki!
Patch: p11-kit-sha3.patch in this folder (one commit, 2 files, +130 lines) Repository: https://github.com/p11-glue/p11-kit Base: master at 63a9098234501fc38b5bccafa25cb88360c0250e (version 0.26.6) Local checkout: D:\p11-kit, branch rpc-sha3-mechanisms, commit 85a891d

Please review for correctness, wire compatibility, and whether upstream maintainers are likely to accept the design. Point out anything wrong or missing. Do not take the claims below on trust: check them against the code.

Problem
When a PKCS#11 module is used remotely (p11-kit server / p11-kit-client), the client only lets through mechanisms the RPC layer knows how to encode (p11_rpc_mechanism_is_supported() in p11-kit/rpc-mechanism.c). Anything else is removed from C_GetMechanismList() by mechanism_list_purge() and refused with CKR_MECHANISM_INVALID (p11-kit/rpc-client.c).

In 0.26.6 the following SHA-3 mechanisms are missing, so they disappear over RPC (upstream issue #630):

digests CKM_SHA3_224/256/384/512
CKM_SHA3_*_HMAC, CKM_SHA3_*_KEY_GEN
CKM_SHA3_*_KEY_DERIVATION, CKM_SHAKE_128/256_KEY_DERIVATION
CKM_SHA3_*_RSA_PKCS, CKM_ECDSA_SHA3_*, CKM_DSA_SHA3_*
Already supported, and not touched: CKM_SHA3_*_RSA_PKCS_PSS, CKM_SHA3_*_HMAC_GENERAL, CKM_HASH_ML_DSA_SHA3_*, CKM_HASH_SLH_DSA_SHA3_*.

Change
p11-kit/rpc-mechanism.c: the 30 mechanisms above are added to the p11_rpc_mechanism_serializers[] table with the generic p11_rpc_buffer_add_byte_array_value / p11_rpc_buffer_get_byte_array_value serializer, plus a comment explaining why.
p11-kit/test-rpc-message.c: new test /rpc-message/mechanism-value-sha3. For each mechanism it checks that:
it is supported;
with no parameter it encodes to exactly 5 bytes (uint32 type + has-param byte 0) and decodes to a NULL parameter, consuming the whole buffer;
a stray 3-byte parameter round-trips unchanged.
Design decision to scrutinise
None of these mechanisms takes a parameter, so the obvious place would be mechanism_has_no_parameters(). It was deliberately NOT used:

Encoding in 0.26.6 (p11_rpc_buffer_add_mechanism / p11_rpc_buffer_get_mechanism):
a no-parameter mechanism is sent as the type only;
any other mechanism is sent as type + has-param byte (+ serialized value if 1).
A 0.26.6 server that does not know a mechanism treats it as "other", reads a has-param byte, and falls back to the byte-array serializer.
So with the no-parameter list, a new client talking to a 0.26.6 server would send the type alone, and the server would read the next field's first byte as has-param: a desynchronised stream.
With the byte-array serializer the client sends has-param = 0, which a 0.26.6 server decodes as a NULL parameter, so it works with unmodified servers. A parameter passed by mistake is forwarded, so the module can reject it, instead of being silently dropped.
Points to check:

Is this compatibility argument right? rpc-server.c:proto_read_mechanism() does not check p11_rpc_mechanism_is_supported().
The pre-0.26 wire format is different (0.25.5 sends an empty byte array for no-parameter mechanisms and has no has-param byte), so 0.25.x compatibility is already broken for all mechanisms (upstream issue #733). Is it right that this patch makes nothing worse there?
Will maintainers prefer consistency with the SHA-2 counterparts, which are in mechanism_has_no_parameters()? Is the comment enough to justify the difference?
Is the list of mechanisms complete and correct? Are all of them really parameterless in PKCS#11 3.0/3.2, especially CKM_SHAKE_*_KEY_DERIVATION and CKM_SHA3_*_KEY_DERIVATION?
Should CKM_DSA_SHA224/256/384/512 (SHA-2 DSA, also missing) be added too, or kept out of scope?
How it was verified, and what was not
Verified (Windows, MSVC 2019, 64-bit, where CK_ULONG is 32-bit):

The real rpc-mechanism.c, rpc-attribute.c, rpc-message.c and common/buffer.c were compiled and linked into a harness running the same checks as the new test. With the patch: 30/30 pass.
The same harness against unpatched master aborts on assert (mechanism_has_sane_parameters (mech->mechanism)) in p11_rpc_buffer_add_mechanism, so the test catches the old behaviour.
CKM_SHA256 still encodes to 4 bytes (unchanged), and a CKM_VENDOR_DEFINED mechanism is still unsupported.
NOT verified:

test-rpc-message.c itself was not compiled or run on Linux (no Linux build environment was available). Check it for compile errors and for warnings under the project's flags.
No end-to-end run through a real p11-kit server / p11-kit-client pair, and no test against an unmodified 0.26.6 server. The compatibility claim comes from reading the code.
Not checked: whether any other place (a mechanism name table, documentation, p11-kit list-mechanisms output) needs the new entries.




From 85a891df35ba72b4b50e33d9917c65d73b635e2e Mon Sep 17 00:00:00 2001
From: kyleckc <59220915+kyleckc@users.noreply.github.com>
Date: Tue, 22 Dec 2026 15:22:57 +0800
Subject: [PATCH] rpc: support the SHA-3 mechanisms

The SHA-3 digests, HMACs, key generation and key derivation
mechanisms, and the RSA PKCS #1 v1.5, ECDSA and DSA signatures with
SHA-3, were unknown to the RPC layer.  The client dropped them from
C_GetMechanismList() and refused them with CKR_MECHANISM_INVALID, so
they were lost when a module was used through p11-kit-client.  Only
the RSA-PSS variants and HashML-DSA/HashSLH-DSA with SHA-3 got
through.

None of them takes a parameter.  They are added to the serializer
table with the plain byte array serializer rather than to
mechanism_has_no_parameters(), so they go out with the has-parameter
byte.  A server without this change parses a mechanism it does not
know that way, and still passes them on with a NULL parameter, so
only the client needs to be updated.  A parameter given by mistake
also reaches the module, which can reject it, instead of being
dropped.

Refs: #630

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Signed-off-by: kyleckc <59220915+kyleckc@users.noreply.github.com>
---
 p11-kit/rpc-mechanism.c    | 41 ++++++++++++++++++
 p11-kit/test-rpc-message.c | 89 ++++++++++++++++++++++++++++++++++++++
 2 files changed, 130 insertions(+)

diff --git a/p11-kit/rpc-mechanism.c b/p11-kit/rpc-mechanism.c
index 52db0d4..f238fed 100644
--- a/p11-kit/rpc-mechanism.c
+++ b/p11-kit/rpc-mechanism.c
@@ -2987,6 +2987,47 @@ static p11_rpc_mechanism_serializer p11_rpc_mechanism_serializers[] = {
 	{ CKM_SHA3_384_RSA_PKCS_PSS, p11_rpc_buffer_add_rsa_pkcs_pss_mechanism_value, p11_rpc_buffer_get_rsa_pkcs_pss_mechanism_value },
 	{ CKM_SHA3_512_RSA_PKCS_PSS, p11_rpc_buffer_add_rsa_pkcs_pss_mechanism_value, p11_rpc_buffer_get_rsa_pkcs_pss_mechanism_value },
 
+	/*
+	 * SHA-3.  None of these takes a parameter, but they are listed here
+	 * rather than in mechanism_has_no_parameters(): that would send the
+	 * mechanism type alone, and a server which does not know them yet
+	 * would read the has-parameter byte that follows from the next
+	 * field.  As plain byte arrays they go out with that byte, so such
+	 * a server still passes them on with a NULL parameter, and a stray
+	 * parameter reaches the module, which can reject it, instead of
+	 * being dropped.
+	 */
+	{ CKM_SHA3_224, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_256, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_384, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_512, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_224_HMAC, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_256_HMAC, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_384_HMAC, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_512_HMAC, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_224_KEY_GEN, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_256_KEY_GEN, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_384_KEY_GEN, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_512_KEY_GEN, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_224_KEY_DERIVATION, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_256_KEY_DERIVATION, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_384_KEY_DERIVATION, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_512_KEY_DERIVATION, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHAKE_128_KEY_DERIVATION, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHAKE_256_KEY_DERIVATION, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_224_RSA_PKCS, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_256_RSA_PKCS, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_384_RSA_PKCS, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_SHA3_512_RSA_PKCS, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_ECDSA_SHA3_224, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_ECDSA_SHA3_256, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_ECDSA_SHA3_384, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_ECDSA_SHA3_512, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_DSA_SHA3_224, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_DSA_SHA3_256, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_DSA_SHA3_384, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+	{ CKM_DSA_SHA3_512, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },
+
 	/* DSA domain parameter generation */
 	{ CKM_DSA_PROBABILISTIC_PARAMETER_GEN, p11_rpc_buffer_add_dsa_parameter_gen_mechanism_value, p11_rpc_buffer_get_dsa_parameter_gen_mechanism_value },
 	{ CKM_DSA_SHAWE_TAYLOR_PARAMETER_GEN, p11_rpc_buffer_add_dsa_parameter_gen_mechanism_value, p11_rpc_buffer_get_dsa_parameter_gen_mechanism_value },
diff --git a/p11-kit/test-rpc-message.c b/p11-kit/test-rpc-message.c
index 2db7cb5..91ba79b 100644
--- a/p11-kit/test-rpc-message.c
+++ b/p11-kit/test-rpc-message.c
@@ -781,6 +781,94 @@ test_mechanism_value (void)
 	p11_rpc_mechanisms_override_supported = mechanisms;
 }
 
+/*
+ * The SHA-3 mechanisms take no parameter, but go out with the
+ * has-parameter byte, as a server which does not know them yet expects.
+ */
+static void
+test_mechanism_value_sha3 (void)
+{
+	static const CK_MECHANISM_TYPE types[] = {
+		CKM_SHA3_224, CKM_SHA3_256, CKM_SHA3_384, CKM_SHA3_512,
+		CKM_SHA3_224_HMAC, CKM_SHA3_256_HMAC,
+		CKM_SHA3_384_HMAC, CKM_SHA3_512_HMAC,
+		CKM_SHA3_224_KEY_GEN, CKM_SHA3_256_KEY_GEN,
+		CKM_SHA3_384_KEY_GEN, CKM_SHA3_512_KEY_GEN,
+		CKM_SHA3_224_KEY_DERIVATION, CKM_SHA3_256_KEY_DERIVATION,
+		CKM_SHA3_384_KEY_DERIVATION, CKM_SHA3_512_KEY_DERIVATION,
+		CKM_SHAKE_128_KEY_DERIVATION, CKM_SHAKE_256_KEY_DERIVATION,
+		CKM_SHA3_224_RSA_PKCS, CKM_SHA3_256_RSA_PKCS,
+		CKM_SHA3_384_RSA_PKCS, CKM_SHA3_512_RSA_PKCS,
+		CKM_ECDSA_SHA3_224, CKM_ECDSA_SHA3_256,
+		CKM_ECDSA_SHA3_384, CKM_ECDSA_SHA3_512,
+		CKM_DSA_SHA3_224, CKM_DSA_SHA3_256,
+		CKM_DSA_SHA3_384, CKM_DSA_SHA3_512,
+	};
+	CK_BYTE stray[] = { 1, 2, 3 };
+	CK_MECHANISM_TYPE *mechanisms;
+	CK_MECHANISM mech;
+	CK_MECHANISM val;
+	p11_buffer buffer;
+	size_t offset;
+	size_t i;
+
+	mechanisms = p11_rpc_mechanisms_override_supported;
+	p11_rpc_mechanisms_override_supported = NULL;
+
+	p11_buffer_init (&buffer, 0);
+
+	for (i = 0; i < ELEMS (types); i++) {
+		assert (p11_rpc_mechanism_is_supported (types[i]));
+
+		/* No parameter: the type and a zero has-parameter byte */
+		mech.mechanism = types[i];
+		mech.pParameter = NULL;
+		mech.ulParameterLen = 0;
+
+		p11_buffer_reset (&buffer, 0);
+		p11_rpc_buffer_add_mechanism (&buffer, &mech);
+		assert (!p11_buffer_failed (&buffer));
+		assert_num_eq (5, buffer.len);
+
+		offset = 0;
+		memset (&val, 0, sizeof (val));
+		assert (p11_rpc_buffer_get_mechanism (&buffer, &offset, &val));
+		assert_num_eq (types[i], val.mechanism);
+		assert_ptr_eq (NULL, val.pParameter);
+		assert_num_eq (0, val.ulParameterLen);
+		assert_num_eq (buffer.len, offset);
+
+		/* A stray parameter is passed on for the module to reject */
+		mech.pParameter = stray;
+		mech.ulParameterLen = sizeof (stray);
+
+		p11_buffer_reset (&buffer, 0);
+		p11_rpc_buffer_add_mechanism (&buffer, &mech);
+		assert (!p11_buffer_failed (&buffer));
+
+		offset = 0;
+		memset (&val, 0, sizeof (val));
+		assert (p11_rpc_buffer_get_mechanism (&buffer, &offset, &val));
+		assert_num_eq (sizeof (stray), val.ulParameterLen);
+
+		val.pParameter = malloc (val.ulParameterLen);
+		assert_ptr_not_null (val.pParameter);
+
+		offset = 0;
+		assert (p11_rpc_buffer_get_mechanism (&buffer, &offset, &val));
+		assert_num_eq (types[i], val.mechanism);
+		assert_num_eq (sizeof (stray), val.ulParameterLen);
+		assert (memcmp (val.pParameter, stray, sizeof (stray)) == 0);
+		assert_num_eq (buffer.len, offset);
+
+		free (val.pParameter);
+	}
+
+	p11_buffer_uninit (&buffer);
+
+	p11_rpc_mechanisms_override_supported = mechanisms;
+}
+
 /*
  * Bit counts arrive on the wire as 64 bit values, but end up in CK_ULONG
  * fields.  Counts that do not fit must be rejected, whether or not the
@@ -1739,6 +1827,7 @@ main (int argc,
 	p11_test (test_date_value_empty, "/rpc-message/date-value-empty");
 	p11_test (test_byte_array_value, "/rpc-message/byte-array-value");
 	p11_test (test_mechanism_value, "/rpc-message/mechanism-value");
+	p11_test (test_mechanism_value_sha3, "/rpc-message/mechanism-value-sha3");
 	p11_test (test_mechanism_value_bits_overflow, "/rpc-message/mechanism-value-bits-overflow");
 	p11_test (test_eddsa_mechanism, "/rpc-message/eddsa-mechanism");
 	p11_test (test_ibm_kyber_mech_param_update, "/rpc-message/ibm-kyber-mech-param-update");
-- 
2.43.0.windows.1

