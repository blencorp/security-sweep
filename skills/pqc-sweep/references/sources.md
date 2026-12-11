# Sources behind rules.json

Every classification in [`rules.json`](../rules.json) comes from the text quoted here. Quotes were taken from the published documents on 2026-12-03. When a document changes, update the quote, the rule and the `sources` entry together.

## ONCD/NSA/CISA joint statement (Dec 2, 2026)

[Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)

The statement names no algorithm, key size, protocol or deadline. What it does say:

> "American SI companies have disclosed discoveries that impact the security of some cryptography currently in use."

> "Our current assessment, in consultation with these technology companies, is that recent SI advances do not present an immediate and widespread threat to that cryptography."

> "it is incumbent upon industry and the government to work together to expeditiously upgrade our digital infrastructure and cybersecurity capabilities"

That is why pqc-sweep records every primitive it recognises, approved ones included: when a specific weakness is disclosed, `scan --algorithm <name>` answers "where do we use it".

## Executive Order 14412 (June 22, 2026)

[Securing the Nation Against Advanced Cryptographic Attacks](https://www.govinfo.gov/content/pkg/DCPD-202600417/html/DCPD-202600417.htm)

Sec. 4(b)(1), guidance requiring each agency to:

> "transition all HVAs and high impact systems to use PQC for key establishment by December 31, 2030;"

> "transition all HVAs and high impact systems to use PQC for digital signatures by December 31, 2031;"

These apply to federal high value assets and high impact systems, excluding National Security Systems. pqc-sweep shows them as reference dates, never as the project's obligation.

Sec. 5(b)(3): within 270 days, CISA with NIST "shall release public guidance describing the agencies' considered view as to the minimum elements for a cryptographic bill of materials." That guidance was not yet published when this was written, so the inventory does not claim to be a CBOM in any particular format.

Sec. 6(b)(3) names "the use of non-FIPS approved algorithms" among cryptographic vulnerabilities for contractor disclosure programs. This is the basis for the `not-approved` class.

## NIST IR 8547 (final, October 2026)

[Transition to Post-Quantum Cryptography Standards](https://doi.org/10.6028/NIST.IR.8547)

Table 2, quantum-vulnerable digital signature algorithms:

| Family | Parameters | Transition |
| --- | --- | --- |
| ECDSA [FIPS186] | ≥ 112 bits of classical security strength | Deprecated after 2030, Disallowed after 2035 |
| EdDSA [FIPS186] | ≥ 128 bits of classical security strength | Deprecated after 2030, Disallowed after 2035 |
| RSA [FIPS186] | ≥ 112 bits of classical security strength | Deprecated after 2030, Disallowed after 2035 |

Table 4, quantum-vulnerable key-establishment schemes:

| Scheme | Parameters | Transition |
| --- | --- | --- |
| Finite Field DH and MQV [SP80056A] | ≥ 112 bits of classical security strength | Deprecated after 2030, Disallowed after 2035 |
| Elliptic Curve DH and MQV [SP80056A] | ≥ 112 bits of classical security strength | Deprecated after 2030, Disallowed after 2035 |
| RSA [SP80056B] | ≥ 112 bits of classical security strength | Deprecated after 2030, Disallowed after 2035 |

Sec. 2.1.1: "These algorithms are vulnerable to Shor's Algorithm on a cryptanalytically relevant quantum computer."

Sec. 3.2.1 (hybrid key establishment): "A hybrid key-establishment mode is defined here to be a key-establishment scheme that is a combination of two or more components that are themselves cryptographic key-establishment schemes." And: "The generic composite key-establishment technique is allowed, even if T is derived from an unapproved source (including a disallowed algorithm)."

Sec. 4.1.2: "At this time, ML-KEM is the only approved post-quantum key-establishment scheme based on public-key cryptography. NIST recommends using ML-KEM-768 as the default parameter set". And: "as long as at least one of the inputs to an approved composite (i.e., hybrid) key-establishment technique comes from an approved key-establishment scheme, … the combination can be FIPS 140-validated, even if other inputs are disallowed."

Table 3 (post-quantum signatures): ML-DSA [FIPS204], SLH-DSA [FIPS205], LMS/HSS and XMSS/XMSS^MT [SP800208]. Table 5 (post-quantum key establishment): ML-KEM-512, -768, -1024 [FIPS203].

Table 6 lists AES-128/192/256 [FIPS197]. Table 7 (AEAD) lists only Ascon-AEAD128 [SP800232]. Table 8 lists SHA-1, SHA-2 and SHA-3 with their security strengths, with note 4: "The SHA-1 hash function is currently deprecated for all remaining technical applications and will be disallowed for use in FIPS-validated cryptographic modules after 2030." Table 8 also lists the SHA-3 family and the XOFs, including "SHAKE128 (assuming large enough output size)" at 128 bits of collision and preimage security; SHAKE128/256 are classed with SHA-3 on that basis. MD5, RIPEMD-160 and BLAKE2 are not in Table 8, so they are classed `not-approved`. That class means "not listed as approved in IR 8547", nothing more.

Sec. 4.2: "agencies are required to support TLS version 1.3 no later than January 2, 2030 [OMB2615]. TLS 1.3 also provides a practical near-term path to quantum-resistant key establishment, including through hybrid key-exchange mechanisms that combine ML-KEM with classical algorithms." pqc-sweep cites OMB M-26-15 only through IR 8547; it has not read the memorandum itself.

## NIST SP 800-131A Rev. 3, initial public draft (October 21, 2024)

[Transitioning the Use of Cryptographic Algorithms and Key Lengths](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd). **A draft.** Rules taken from it say "(draft)" in their status.

- Sec. 2 (TDEA): "Encryption using TDEA is disallowed." "Decryption using TDEA is allowed for legacy use."
- Sec. 2.2: ECB is disallowed for encrypting secret data and allowed for legacy use.
- Sec. 3 (DSA): "Signature generation using DSA is disallowed." "Verification of DSA digital signatures is allowed for legacy use when using previously approved domain parameters and private keys."
- Sec. 11 (SHA-1): "SHA-1 is disallowed for digital signature generation." "When used for digital signature verification, SHA-1 is allowed for legacy use." This is why a certificate signed with SHA-1 is reported as `disallowed`, not only `deprecated`.
- Sec. 1 summary: "deprecates SHA-1 and the 224-bit hash functions through December 31, 2030, and disallows them thereafter for applying cryptographic protection".
- Sec. 13 (HMAC): "HMAC generation using SHA-1 or the 224-bit hash functions (i.e., SHA-224, SHA-512/224, or SHA3-224) and keys providing ≥ 112 bits of security strength is deprecated through December 31, 2030, and disallowed thereafter." And: "HMAC verification using SHA-1 or the 224-bit hash functions ... is acceptable through December 31, 2030, and allowed for legacy use thereafter." HMAC generation with SHA-256, SHA-384, SHA-512, SHA-512/256 and SHA3-256/384/512 is acceptable with keys of at least 128 bits of security strength.

## OpenSSH (read 2026-12-11)

[OpenSSH 9.0 release notes](https://www.openssh.org/txt/release-9.0): "use the hybrid Streamlined NTRU Prime + x25519 key exchange method by default ("sntrup761x25519-sha512@openssh.com")."

[OpenSSH 10.0 release notes](https://www.openssh.org/txt/release-10.0): "ssh(1): the hybrid post-quantum algorithm mlkem768x25519-sha256 is now used by default for key agreement." The same release notes: "this removes the "diffie-hellman-group*" and "diffie-hellman-group-exchange-*" methods from the default KEXAlgorithms list."

[OpenSSH, Post-Quantum Cryptography](https://www.openssh.org/pq.html):

> "OpenSSH versions 9.0 and greater support `sntrup761x25519-sha512` and versions 9.9 and greater support `mlkem768x25519-sha256`."

> "OpenSSH has supported post-quantum key agreement to prevent "store now, decrypt later" attacks for several years"

> "The only urgency for signature algorithms is ensuring that all classical signature keys are retired in advance of cryptographically-relevant computers becoming a reality."

> "OpenSSH will add support for post-quantum signature algorithms in the future."

OpenSSH algorithm names (key exchanges, key types, signature algorithms, ciphers, MACs) come from `ssh -Q kex`, `ssh -Q key`, `ssh -Q sig`, `ssh -Q HostKeyAlgorithms`, `ssh -Q cipher` and `ssh -Q mac` (OpenSSH 10.3p1), plus `ssh-dss`, `arcfour*` and `blowfish-cbc`, which current OpenSSH has removed but old configs still name. Which of them use SHA-1 is read from the name (`-sha1`, and `ssh-rsa`/`ssh-dss`, whose signatures use SHA-1). TLS group names come from `openssl list -all-tls-groups` (OpenSSL 4.1). SHA-1 and DSA signature *verification* is legacy use (SP 800-131A Rev. 3 draft, Sec. 3 and 11, quoted below); UMAC is in none of the cited documents, so it is classed `review`.

What pqc-sweep takes from these: the SSH key-exchange target (`mlkem768x25519-sha256`, and that both ends need OpenSSH 9.9 or later), the reason SSH signature lists are blocked, and the reason given for the plan's order. `sntrup761x25519-sha512` is classed `not-approved` on IR 8547 alone (ML-KEM is the only approved post-quantum key-establishment scheme, Sec. 4.1.2 and Table 5); OpenSSH's own view that it resists quantum attacks is not a NIST status. Which key exchanges a server's OpenSSH offers comes from running `ssh -Q kex`, never from a version table.

## Plan order

`plan` lists findings by the earliest reference date that applies to their use: TLS 1.3 support by Jan 2, 2030 (IR 8547 Sec. 4.2) and PQC key establishment by Dec 31, 2030 (EO 14412 Sec. 4(b)(1)) first, then PQC signatures by Dec 31, 2031 (EO 14412 Sec. 4(b)(1)), then everything else. Keys whose use is not known yet go in the first tier until it is known. The tiers and their wording are in `rules.json` (`priorities`).

## Named provider TLS policies (read 2026-12-11)

`rules.json` `tls_policies` lists each policy by exact name with the TLS versions its provider's table gives and whether the provider says it offers hybrid ML-KEM key exchange. A name not listed is unrecognised (INCOMPLETE). Policies the pages describe only in prose that was not read word for word (AWS ELB RFC 9151, CNSA 2.0, FS and most FIPS policies; Amazon OpenSearch; AWS Transfer Family) are not listed.

- [AWS Elastic Load Balancing](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) ([Network Load Balancer page](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html)): "Security policies with PQ in their names offer hybrid post-quantum key exchange." "The hybrid post-quantum policies support the `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` groups." "Hybrid post-quantum key exchange is available on TLS 1.3 connections only." Defaults: console "`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`"; other methods "`ELBSecurityPolicy-2016-08`". Versions per policy are from the pages' protocol tables.
- [Amazon API Gateway](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-custom-domain-tls-version.html): "Policies that contain `PQ` in the title use Post-Quantum Cryptography (PQC) to implement hybrid key exchange algorithms for TLS." "`TLS_1_0` and `TLS_1_2` are legacy security policies." Versions per policy are from the page's regional, private and edge-optimized tables.
- [Azure Application Gateway](https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview): the five predefined policies (`AppGwSslPolicy20150501`, `20170401`, `20170401S`, `20220101`, `20220101S`) with their minimum versions; "`defaultPredefinedSslPolicy:[AppGwSslPolicy20220101]`". The page names no post-quantum or ML-KEM key exchange, so none of them is counted as hybrid.
- [AWS Load Balancer Controller](https://kubernetes-sigs.github.io/aws-load-balancer-controller/latest/guide/ingress/annotations/): "`alb.ingress.kubernetes.io/ssl-policy` | string | ELBSecurityPolicy-2016-08". This default is quoted when an ALB Ingress sets no policy; it is not applied as a finding, since the controller release decides it.
- [ingress-nginx ConfigMap](https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/): "`ssl-protocols` | string | \"TLSv1.2 TLSv1.3\"". There is no per-Ingress annotation for TLS versions or curves, so an nginx Ingress is covered only by a ConfigMap in the project.
- [Traefik TLSOption](https://doc.traefik.io/traefik/reference/routing-configuration/kubernetes/crd/tls/tlsoption/): `minVersion`, `maxVersion` and `curvePreferences`, with Go curve names (`CurveP256`, `CurveP384`, `CurveP521`, `X25519`, `X25519MLKEM768`, ...). "When `curvePreferences` is not set, Traefik uses the Go defaults, which include post-quantum hybrid key exchanges".
- [Google Cloud SSL policies](https://docs.cloud.google.com/load-balancing/docs/ssl-policies-concepts) and [GKE FrontendConfig](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/ingress-configuration): "The `sslPolicy` field in the FrontendConfig references the name of an SSL policy in the same Google Cloud project". A Google Cloud policy's versions are read from its `google_compute_ssl_policy` resource when the project defines it.
- Envoy Gateway `ClientTrafficPolicy` (`tls.minVersion`, `tls.maxVersion`, `tls.ecdhCurves`) and Istio `Gateway` (`minProtocolVersion`, `maxProtocolVersion`) field names are from their API references, not quoted word for word.

## FIPS 203, 204, 205 (August 13, 2024)

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final): ML-KEM
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): ML-DSA
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final): SLH-DSA

## Not sourced, so not classified

- **RSA and EC key sizes.** IR 8547's transition dates apply at ≥ 112 bits of classical security strength (≥ 128 for EdDSA), and the statuses say so. The size is shown for certificates and public keys, but no rule maps a key size to a security strength, so a smaller key is not judged.
- **Ciphers not listed in IR 8547** (ChaCha20, XSalsa20, Blowfish, RC4, DES) are `not-approved` because they are absent from Tables 6 and 7. No strength judgement is made beyond that.
- **Configuration and key spec names** for HAProxy (`ssl-min-ver`, `no-tlsv1x`, `curves`), Envoy (`tls_minimum_protocol_version`, `ecdh_curves`), ingress-nginx (`ssl-protocols`, `ssl-ecdh-curve`), Terraform attributes and KMS key specs (AWS, Google Cloud, Azure, `tls_private_key`) are from each product's documentation as the authors know it; they were not quoted here. They only decide which setting is read: the classification of what it names (a TLS version, a group, RSA or EC) comes from the rules above. An unlisted key spec shaped like one is reported as unrecognised, never guessed.
- **Certificate and key OIDs** come from `openssl list -public-key-algorithms` and `openssl list -signature-algorithms` (OpenSSL 4.1), not from memory.
