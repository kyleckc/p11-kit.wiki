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