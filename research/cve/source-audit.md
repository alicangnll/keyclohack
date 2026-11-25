# Source audit: Keycloak CVE sources vs `reports/cve-matrix.json`

- **Audit task:** task-22 (source reconciliation, playbook generator input)
- **Generated (UTC):** 2026-11-25T23:28:20Z
- **Matrix snapshot:** `reports/cve-matrix.json`, 382 CVEs, sha256 `949696b22466a051bda36e41f21a670ef264c0ff264589a310a1e3fbbc6e4a89`, mtime 2026-11-25T23:12:10Z (unchanged during audit: True)

## Headline

All three supplied sources were fetched completely: **16/16** Cybersecurity Help listing pages (312 vulnerability rows, 310 unique CVEs), **406/406** NVD API records and **84/84** published GitHub security advisories. No source failed. The NVD and GitHub HTML pages supplied by the user are JavaScript shells, so their documented JSON APIs were used and that degradation is recorded below.

The union of the three sources is **446 CVEs**; the matrix has **382**. **80 source CVEs are absent from the matrix**, but **none is a Keycloak-server CVE**: 4 rejected CVEs, 7 Keycloak plugin/adapter CVEs, 22 third-party dependency CVEs (10 of them mapped by CSH to Keycloak fix versions) and 47 third-party products that merely mention Keycloak in their NVD description. Every one of the 84 GitHub advisories is already in the matrix, so no server-coverage gap was found. 66 of the 80 missing CVEs are not documented in `research/cve/raw/excluded.json` (bookkeeping gap only).

## Sources fetched

| Source | URL(s) used | Fetch window (UTC) | HTTP | Records listed | Unique CVEs | In matrix | Missing |
|---|---|---|---|---|---|---|---|
| Cybersecurity Help VDB - Keycloak | https://www.cybersecurity-help.cz/vdb/soft/keycloak/keycloak/ (+ `/page/2/` ... `/page/16/`) | 2026-11-25T23:17:20Z to 2026-11-25T23:19:01Z | 200 on 16/16 | 312 rows (310 with CVE + 2 without) | 310 | 288 | 22 |
| NVD API 2.0 keyword `keycloak` | `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=keycloak&resultsPerPage=2000` | response timestamp 2026-11-25T23:17:12.643 | 200 | 406 records | 406 | 348 | 58 |
| GitHub repo security advisories | `https://api.github.com/repos/keycloak/keycloak/security-advisories?per_page=100&state=published` | page 1 2026-11-25T23:17:19Z; pagination check 2026-11-25T23:19:09Z | 200 on 2/2 | 84 published advisories | 84 | 84 | 0 |

Supplied (user) URLs, recorded for the record:

- NVD HTML search: `https://nvd.nist.gov/vuln/search?offset=0&rowCount=200&keyword=keycloak&resultType=records` - returns a 2,268-byte JS shell with **0 CVE records** (HTTP 200); API substituted.
- GitHub HTML advisories: `https://github.com/keycloak/keycloak/security/advisories` - server-rendered HTML exposes only **10 GHSA links / 0 CVE ids** (HTTP 200); API substituted.

## Delta A - in sources, missing from matrix (80)

Classification (disjoint per source: 22 CSH-only + 58 NVD-only + 0 GitHub-only):

| Category | Count | Meaning |
|---|---|---|
| rejected CVE | 4 | NVD `vulnStatus=Rejected`; identifiers must not be used |
| Keycloak plugin/adapter CVE | 7 | Jenkins/HYPR/Duo plugins, Apache Airflow or Camel Keycloak components - not the Keycloak server |
| third-party dependency mapped to Keycloak release | 22 | Netty, Quarkus, Bouncy Castle, XStream, Commons Lang, pgjdbc, Jakarta Mail, Infinispan, MySQL Connector/J, Apache Sling, Vert.x, lodash |
| third-party product mentions Keycloak | 47 | NVD keyword false positives (phpMyFAQ, ZITADEL, Eclipse BaSyx, CAST Imaging, Apache Airflow, OpenRemote, etc.) |

| CVE | Source(s) | Category | Prior exclusion documented? | Evidence |
|---|---|---|---|---|
| `CVE-2021-44549` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | no | CSH VU98523 #VU98523 - Improper Certificate Validation; fixed in 26.0.4, 26.1.0; Apache Sling Commons Messaging Mail provides a simple layer on top of JavaMail/Jakarta Mail for OSGi to send mails via  |
| `CVE-2023-21971` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | no | CSH VU75274 #VU75274 - Improper input validation; fixed in 24.0.0; Vulnerability in the MySQL Connectors product of Oracle MySQL (component: Connector/J). Supported versions that are affected are 8.0. |
| `CVE-2024-12397` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | no | CSH VU103760 #VU103760 - Improper input validation; fixed in 26.2.0; A flaw was found in Quarkus-HTTP, which incorrectly parses cookies with certain value-delimiting characters in incoming requests. T |
| `CVE-2024-29857` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: not identified as a Keycloak product vulnerability | CSH VU89218 #VU89218 - Resource exhaustion; fixed in 25.0.0; An issue was discovered in ECCurve.java and ECCurve.cs in Bouncy Castle Java (BC Java) before 1.78, BC Java LTS before 2.73.6, BC-FJA befor |
| `CVE-2024-30171` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: not identified as a Keycloak product vulnerability | CSH VU89219 #VU89219 - Observable discrepancy; fixed in 25.0.0; An issue was discovered in Bouncy Castle Java TLS API and JSSE Provider before 1.78. Timing-based leakage may occur in RSA based handsha |
| `CVE-2024-30172` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | no | CSH VU89220 #VU89220 - Loop with Unreachable Exit Condition ('Infinite Loop'); fixed in 25.0.0; An issue was discovered in Bouncy Castle Java Cryptography APIs before 1.78. An Ed25519 verification cod |
| `CVE-2024-47072` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | no | CSH VU100095 #VU100095 - Memory corruption; fixed in 26.1.3, 26.2.0; XStream is a simple library to serialize objects to XML and back again. This vulnerability may allow a remote attacker to terminate |
| `CVE-2025-0736` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | no | CSH VU105974 #VU105974 - Information Exposure Through Log Files; fixed in 26.1.3, 26.2.0; A flaw was found in Infinispan, when using JGroups with JDBC_PING. This issue occurs when an application inadv |
| `CVE-2025-48924` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | no | CSH VU113607 #VU113607 - Uncontrolled Recursion; fixed in 26.4.0; Uncontrolled Recursion vulnerability in Apache Commons Lang. This issue affects Apache Commons Lang: Starting with commons-lang:common |
| `CVE-2025-49146` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | no | CSH VU112166 #VU112166 - Improper Authentication; fixed in 26.3.2; pgjdbc is an open source postgresql JDBC Driver. From 42.7.4 and until 42.7.7, when the PostgreSQL JDBC driver is configured with cha |
| `CVE-2025-49574` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | no | CSH VU113811 #VU113811 - Exposure of resource to wrong sphere; fixed in 26.3.2; Quarkus is a Cloud Native, (Linux) Container First framework for writing Java applications. In versions prior to 3.24.1, |
| `CVE-2025-58056` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: Netty request smuggling (third-party dependency) | CSH VU114760 #VU114760 - Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling'); fixed in 26.3.5; Netty is an asynchronous event-driven network application framework for development o |
| `CVE-2025-58057` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: Netty Brotli DoS (third-party dependency) | CSH VU114761 #VU114761 - Resource exhaustion; fixed in 26.3.5; Netty is an asynchronous event-driven network application framework for rapid development of maintainable high performance protocol serve |
| `CVE-2025-66560` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: Quarkus REST worker exhaustion (third-party dependency) | CSH VU121068 #VU121068 - Resource Management Errors; fixed in 26.5.2; Quarkus is a Cloud Native, (Linux) Container First framework for writing Java applications. Prior to versions 3.31.0, 3.27.2, and  |
| `CVE-2025-67735` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: not identified as a Keycloak product vulnerability | CSH VU119966 #VU119966 - Improper Neutralization of CRLF Sequences ('CRLF Injection'); fixed in 26.5.2; Netty is an asynchronous, event-driven network application framework. In versions prior to 4.1.1 |
| `CVE-2025-7962` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | no | CSH VU114346 #VU114346 - Command injection; fixed in 26.3.3, 26.4.0; In Jakarta Mail versions prior to 2.0.2 it is possible to perform an SMTP Injection by utilizing the \r and \n UTF-8 characters to  |
| `CVE-2026-1002` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: Eclipse Vert.x static handler (third-party dependency) | CSH VU144038 #VU144038 - Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling'); fixed in 26.5.7; The Vert.x Web static handler component cache can be manipulated to deny the access t |
| `CVE-2026-33870` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: Netty HTTP request smuggling (third-party dependency) | CSH VU124422 #VU124422 - Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling'); fixed in 26.6.2; Netty is an asynchronous, event-driven network application framework. In versions pri |
| `CVE-2026-33871` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: Netty HTTP/2 DoS (third-party dependency) | CSH VU124423 #VU124423 - Allocation of Resources Without Limits or Throttling; fixed in 26.6.2; Netty is an asynchronous, event-driven network application framework. In versions prior to 4.1.132.Final |
| `CVE-2026-42581` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: Netty TE+CL smuggling (third-party dependency) | CSH VU130214 #VU130214 - Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling'); fixed in 26.6.3; Netty is an asynchronous, event-driven network application framework. Prior to 4.2.13 |
| `CVE-2026-4800` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: lodash code injection (npm dependency) | CSH VU125803 #VU125803 - Improper Control of Generation of Code ('Code Injection'); fixed in 26.6.3; The fix for CVE-2021-23337 added validation for the variable option in _.template but did not apply |
| `CVE-2026-5588` | cybersecurity-help | third_party_dependency_mapped_by_csh_to_keycloak_release | yes: Bouncy Castle PKIX (third-party dependency) | CSH VU132260 #VU132260 - Use of a Broken or Risky Cryptographic Algorithm; fixed in 26.6.2; Use of a Broken or Risky Cryptographic Algorithm vulnerability in Legion of the Bouncy Castle Inc. BC-JAVA b |
| `CVE-2021-3141` | nvd | third_party_product_mentions_keycloak | no | NVD Modified: In Unisys Stealth (core) before 6.0.025.0, the Keycloak password is stored in a recoverable format that might be accessible by a local attacker, who could gain access to the Management S |
| `CVE-2022-1970` | nvd | rejected_cve | no | NVD Rejected: Rejected reason: The originally reported issue in https://github.com/syedsohaibkarim/OpenRedirect-Keycloak18.0.0 is a known misconfiguration, and recommendation already exists in the Key |
| `CVE-2022-27225` | nvd | third_party_product_mentions_keycloak | no | NVD Modified: Gradle Enterprise before 2021.4.3 relies on cleartext data transmission in some situations. It uses Keycloak for identity management services. During the sign-in process, Keycloak sets b |
| `CVE-2022-36051` | nvd | third_party_product_mentions_keycloak | no | NVD Modified: ZITADEL combines the ease of Auth0 and the versatility of Keycloak.**Actions**, introduced in ZITADEL **1.42.0** on the API and **1.56.0** for Console, is a feature, where users with rol |
| `CVE-2023-1477` | nvd | keycloak_plugin_or_adapter | no | NVD Modified: Improper Authentication vulnerability in HYPR Keycloak Authenticator Extension allows Authentication Abuse.This issue affects HYPR Keycloak Authenticator Extension: before 7.10.2, before |
| `CVE-2023-22492` | nvd | third_party_product_mentions_keycloak | no | NVD Modified: ZITADEL is a combination of Auth0 and Keycloak. RefreshTokens is an OAuth 2.0 feature that allows applications to retrieve new access tokens and refresh the user's session without the ne |
| `CVE-2023-24456` | nvd | keycloak_plugin_or_adapter | no | NVD Modified: Jenkins Keycloak Authentication Plugin 2.3.0 and earlier does not invalidate the previous session on login. |
| `CVE-2023-24457` | nvd | keycloak_plugin_or_adapter | no | NVD Modified: A cross-site request forgery (CSRF) vulnerability in Jenkins Keycloak Authentication Plugin 2.3.0 and earlier allows attackers to trick users into logging in to the attacker's account. |
| `CVE-2023-49594` | nvd | keycloak_plugin_or_adapter | no | NVD Modified: An information disclosure vulnerability exists in the challenge functionality of instipod DuoUniversalKeycloakAuthenticator 1.0.7 plugin. A specially crafted HTTP request can lead to a d |
| `CVE-2024-34529` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: Nebari through 2024.4.1 prints the temporary Keycloak root password. |
| `CVE-2024-34706` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: Valtimo is an open source business process and case management platform. When opening a form in Valtimo, the access token (JWT) of the user is exposed to `api.form.io` via the the `x-jwt |
| `CVE-2024-5203` | nvd | rejected_cve | no | NVD Rejected: Rejected reason: After careful review of CVE-2024-5203, it has been determined that the issue is not exploitable in real-world scenarios. Moreover, the exploit assumes that the attacker  |
| `CVE-2024-53843` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: @dapperduckling/keycloak-connector-server is an opinionated series of libraries for Node.js applications and frontend clients to interface with keycloak. A Reflected Cross-Site Scripting |
| `CVE-2025-1333` | nvd | third_party_product_mentions_keycloak | no | NVD Analyzed: IBM MQ Container when used with the IBM MQ Operator LTS 2.0.0 through 2.0.29, MQ Operator CD 3.0.0, 3.0.1, 3.1.0 through 3.1.3, 3.3.0, 3.4.0, 3.4.1, 3.5.0, 3.5.1, and MQ Operator SC2 3.2 |
| `CVE-2025-14010` | nvd | third_party_product_mentions_keycloak | no | NVD Modified: A flaw was found in ansible-collection-community-general. This vulnerability allows for information exposure (IE) of sensitive credentials, specifically plaintext passwords, via verbose  |
| `CVE-2025-48374` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: zot is ancontainer image/artifact registry based on the Open Container Initiative Distribution Specification. Prior to version 2.1.3 (corresponding to pseudoversion 1.4.4-0.2025052216082 |
| `CVE-2025-49006` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: Wasp (Web Application Specification) is a Rails-like framework for React, Node.js, and Prisma. Prior to version 0.16.6, Wasp authentication has a vulnerability in the OAuth authenticatio |
| `CVE-2025-59874` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: HCL Hive Telco Observability is affected by a Required directives missing from the CSP issue is detected in keycloak component of the web application. Missing essential directiv |
| `CVE-2025-68833` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: HCL Hive Keycloak IAM Instance is affected by insufficient granularity of access control which could allow an attacker unauthorized access to resources. |
| `CVE-2026-105301` | nvd | rejected_cve | yes: rejected CVE (NVD/cvelist state=REJECTED) | NVD Rejected: Rejected reason: This candidate was rejected after further investigation determined that it is not a security vulnerability. The client certificate chain is validated during mTLS negotia |
| `CVE-2026-109858` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: CAST Imaging has multiple path traversal vulnerabilities in various endpoints. The application does not properly validate the path parameters, allowing an authenticated attacker |
| `CVE-2026-109859` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: CAST Imaging has a missing authentication vulnerability in the "/api/auth/keycloak/users/{username}" endpoint. An unauthenticated remote attacker can modify the email address of |
| `CVE-2026-109861` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: CAST Imaging contains a hardcoded authentication token in the "KeyCloakController" class of auth-service.jar. An attacker who gains access to the source code, application packag |
| `CVE-2026-111882` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: phpMyFAQ 3.2.0-alpha before 4.1.9 and 4.2.0-alpha before 4.2.0-beta contains an authentication bypass vulnerability that allows IdP-authenticated users to skip TOTP two-factor authentica |
| `CVE-2026-111898` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: phpMyFAQ 4.2.0-alpha before 4.2.0-beta contains an authentication bypass vulnerability that allows Keycloak users to take over local accounts by matching preferred_username or email. Att |
| `CVE-2026-113508` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: Apache Airflow's logout endpoint attempted to revoke the presented token on the server, but any failure during revocation was silently ignored and logout still reported success. |
| `CVE-2026-115216` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: In Eclipse ioFog Operator versions 3.8.0 before 3.9.2, TLS certificate verification is disabled when the operator contacts the Controller API and when it logs in to an external OIDC issu |
| `CVE-2026-123047` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: In Eclipse BaSyx Helm Charts versions 3.0.0-rc.1 to 3.12.1 of the `basyx` chart, deployments with the bundled Keycloak enabled store the passwords of the Keycloak users that the chart cr |
| `CVE-2026-123059` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: In Eclipse BaSyx Helm Charts version 2.2.0 of the `aas-basyx-v2-full` chart, deployments with the bundled Keycloak enabled store the client secret of the `basyx-technical-user` OAuth2 cl |
| `CVE-2026-124436` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: OpenRemote before 1.32.2 contains an improper authorization vulnerability that allows realm administrators to access and modify global resources by calling admin endpoints lacki |
| `CVE-2026-129179` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: U.S Department of the Interior Unstable Slope Management Program allows attackers with valid local application credentials to establish an application session by sending JSON PO |
| `CVE-2026-130347` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: phpMyFAQ before 4.1.12 and 4.2.0-alpha before 4.2.0-RC.2 contains an authentication bypass in password reset, letting external-identity accounts receive local passwords. Attackers with m |
| `CVE-2026-133659` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: Flowintel contains multiple SSO identity and organisation trust boundary violations that collectively allow account takeover, privilege escalation, and unauthorized access to private cas |
| `CVE-2026-1518` | nvd | rejected_cve | yes: rejected CVE (NVD/cvelist state=REJECTED) | NVD Rejected: Rejected reason: DO NOT USE THIS CANDIDATE NUMBER. After further review by the Keycloak project and Red Hat, the reported SSRF via client registration/backchannel notification URIs was d |
| `CVE-2026-23552` | nvd | third_party_product_mentions_keycloak | no | NVD Analyzed: Cross-Realm Token Acceptance Bypass in KeycloakSecurityPolicy Apache Camel Keycloak component. The Camel-Keycloak KeycloakSecurityPolicy does not validate the iss (issuer) claim of JWT t |
| `CVE-2026-30949` | nvd | third_party_product_mentions_keycloak | no | NVD Analyzed: Parse Server is an open source backend that can be deployed to any infrastructure that can run Node.js. Prior to 9.5.2-alpha.5 and 8.6.18, the Keycloak authentication adapter does not va |
| `CVE-2026-33584` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: Exposed Keycloak management service in the Arqit Symmetric Key Agreement Platform enables unauthorized access to sensitive debug information such as metrics and health data. This issue a |
| `CVE-2026-33585` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: Improper management of the idle timeout parameter in the Keycloak interface of the Arqit SKA-Platform enables an attacker to impersonate an authenticated tenant user via an unexpired bro |
| `CVE-2026-40948` | nvd | keycloak_plugin_or_adapter | no | NVD Analyzed: The Keycloak authentication manager in `apache-airflow-providers-keycloak` did not generate or validate the OAuth 2.0 `state` parameter on the login / login-callback flow, and did not us |
| `CVE-2026-41166` | nvd | third_party_product_mentions_keycloak | no | NVD Analyzed: OpenRemote is an open-source internet-of-things platform. Prior to version 1.22.1, a user who has `write:admin` in one Keycloak realm can call the Manager API to update Keycloak realm ro |
| `CVE-2026-46389` | nvd | third_party_product_mentions_keycloak | no | NVD Analyzed: UDS Identity Config builds the Keycloak configuration image (realm, plugins, theme, truststore, JARs) consumed by UDS Core's Identity deployment. In versions 0.11.0 through 0.26.0, a log |
| `CVE-2026-46455` | nvd | third_party_product_mentions_keycloak | no | NVD Analyzed: Insufficient Session Expiration vulnerability in Apache Camel Keycloak Component. The camel-keycloak security helper KeycloakSecurityHelper.parseAndVerifyAccessToken builds a Keycloak To |
| `CVE-2026-48726` | nvd | third_party_product_mentions_keycloak | no | NVD Analyzed: A bug in Apache Airflow's auth manager logout handling left previously-issued JWT tokens valid after the user clicked logout in the UI: the logout flow for `FabAuthManager` and `Keycloak |
| `CVE-2026-53573` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: GeoNetwork is a catalog application to manage spatially referenced resources. From 3.12.0 until 4.2.16 and 4.4.11, unsafe redirect validation in GeonetworkOAuth2LoginAuthenticat |
| `CVE-2026-53913` | nvd | third_party_product_mentions_keycloak | no | NVD Analyzed: Improper Authentication, Missing Authentication for Critical Function, Not Failing Securely ('Failing Open') vulnerability in Apache Camel Keycloak Component. The KeycloakSecurityPolicy  |
| `CVE-2026-68971` | nvd | third_party_product_mentions_keycloak | no | NVD Analyzed: Apache Airflow's asset materialization endpoint (`POST /api/v2/assets/{asset_id}/materialize`) and the XCom result check on `wait_dag_run_until_finished` authorized the target Dag withou |
| `CVE-2026-76186` | nvd | keycloak_plugin_or_adapter | no | NVD Analyzed: Apache Airflow Keycloak provider: from Airflow 3.3 the Keycloak auth manager takes a user's identity from the signed Airflow session token but takes the Keycloak access and refresh token |
| `CVE-2026-76187` | nvd | keycloak_plugin_or_adapter | no | NVD Analyzed: Apache Airflow Keycloak provider: the unauthenticated token endpoint accepts a client-credentials grant for any confidential client registered in the Keycloak realm, not only the client  |
| `CVE-2026-77995` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: Joomla Extension - miniorange.com - Arbitrary account takeover in miniOrange OAuth Client < 3.2.0, OAuth Single Sign-On – OIDC SSO < 1.2.2, Login with Keycloak OAuth Single Sign-On (SSO) |
| `CVE-2026-82461` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: pac4j-oidc before 6.5.6 fails to verify access token signatures, issuers, audiences, or expiry when extracting Keycloak realm and client roles. Attackers can forge access tokens |
| `CVE-2026-85301` | nvd | third_party_product_mentions_keycloak | no | NVD Undergoing Analysis: Improper Authentication vulnerability in Apache Camel Keycloak component. This issue affects Apache Camel: from 4.15.0 before 4.18.5, from 4.19.0 before 4.22.1. The security p |
| `CVE-2026-86464` | nvd | third_party_product_mentions_keycloak | no | NVD Deferred: In the current development version of Eclipse aeriOS, for which no official release has yet been published, the Identity Manager (IdM) deployment included insecure default configurations |
| `CVE-2026-86467` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: Apache Airflow Amazon provider: the AWS auth manager's SAML login flow does not bind the authentication response to the browser that began it. The login handler discards the Aut |
| `CVE-2026-86468` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: Apache Airflow's CLI records its arguments in the audit log but masks secrets by argument position, so some supported command shapes leave secrets in cleartext, for example a tr |
| `CVE-2026-92141` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: Jenkins Keycloak Authentication Plugin 2.4.1 and earlier does not restrict the redirect URL after login, allowing attackers to perform phishing attacks. |
| `CVE-2026-92228` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: The Apache Airflow Keycloak provider's multi-team provisioning (`_attach_team_permissions`) granted every team role global read access to audit logs. Deployments that enable mul |
| `CVE-2026-95663` | nvd | third_party_product_mentions_keycloak | no | NVD Analyzed: Insufficient Session Expiration vulnerability in Apache Camel Keycloak component. This issue affects Apache Camel: from 4.16.0 before 4.18.5, from 4.19.0 before 4.22.2. When token intros |
| `CVE-2026-96806` | nvd | third_party_product_mentions_keycloak | no | NVD Awaiting Analysis: The Apache Airflow Keycloak auth manager did not end the session on logout: the logout route revoked the presented token, but `KeycloakJWTMiddleware` then issued a new, unrevoke |

### Prior-exclusion bookkeeping

- Documented in `research/cve/raw/excluded.json`: **14/80**
- Not documented there: **66/80** (2 rejected, 7 plugin/adapter, 47 third-party mentions, 10 CSH-mapped dependency CVEs)

## Delta B - in matrix, not in any of the three sources (16)

| CVE | Matrix category | Severity | Why it is not in these sources | Source tags in matrix |
|---|---|---|---|---|
| `CVE-2021-3856` | path-traversal | medium | NVD keyword-search blind spot (RH-SSO wording / no literal "keycloak") | embedded DB, OpenCVE/Feedly, Vulmon/GitHub |
| `CVE-2022-1466` | auth-bypass | medium | NVD keyword-search blind spot (RH-SSO wording / no literal "keycloak") | embedded DB, OpenCVE/Feedly |
| `CVE-2023-48795` | auth-bypass | medium | SSH dependency (Terrapin); NVD description does not mention Keycloak | embedded DB, OpenCVE/Feedly, CISA Vulnrichment |
| `CVE-2026-102826` | dependency | high | Cloud-IAM dependency roll-up (other research feed) | Cloud-IAM, OX/Cloud-IAM, CISA Vulnrichment |
| `CVE-2026-102827` | dependency | high | Cloud-IAM dependency roll-up (other research feed) | Cloud-IAM, OX/Cloud-IAM, CISA Vulnrichment |
| `CVE-2026-102828` | dependency | critical | Cloud-IAM dependency roll-up (other research feed) | Cloud-IAM, OX/Cloud-IAM, CISA Vulnrichment |
| `CVE-2026-102829` | dependency | critical | Cloud-IAM dependency roll-up (other research feed) | Cloud-IAM, OX/Cloud-IAM, CISA Vulnrichment |
| `CVE-2026-111497` | dependency | critical | Cloud-IAM dependency roll-up (other research feed) | Cloud-IAM, OX/Cloud-IAM, CISA Vulnrichment |
| `CVE-2026-114938` | rce | critical | Java runtime dependency (Java4Shell); NVD description is Oracle Java | embedded DB, CISA Vulnrichment |
| `CVE-2026-116470` | info-disclosure | medium | Documented from GitHub issue/Vulmon dossier; no NVD record at audit time | embedded DB, Vulmon/GitHub |
| `CVE-2026-119605` | auth-bypass | low | Documented from GitHub issue/Vulmon dossier; no NVD record at audit time | embedded DB, Vulmon/GitHub |
| `CVE-2026-133220` | auth-bypass | medium | Documented from GitHub issue/Vulmon dossier; no NVD record at audit time | embedded DB, Vulmon/GitHub |
| `CVE-2026-19032` | dependency | medium | Cloud-IAM dependency roll-up (other research feed) | Cloud-IAM, OX/Cloud-IAM, CISA Vulnrichment |
| `CVE-2026-68497` | dependency | high | Cloud-IAM dependency roll-up (other research feed) | Cloud-IAM, OX/Cloud-IAM, CISA Vulnrichment |
| `CVE-2026-83557` | dependency | medium | Cloud-IAM dependency roll-up (other research feed) | Cloud-IAM, OX/Cloud-IAM, CISA Vulnrichment |
| `CVE-2026-91776` | dependency | high | Cloud-IAM dependency roll-up (other research feed) | Cloud-IAM, OX/Cloud-IAM, CISA Vulnrichment |

## NVD keyword-search anomaly (important limitation)

The supplied query `keywordSearch=keycloak` returns 406 records, but NVD holds Keycloak CVEs it does not return:

- `CVE-2026-9799` - NVD record exists (Analyzed; description uses `org.keycloak.authorization`) and it has a GitHub advisory; it is **not** in the 406 results, but `keywordSearch=org.keycloak` (12 results) does return it. Dotted package names defeat whole-keyword matching.
- `CVE-2021-3856` and `CVE-2022-1466` - in the matrix and in NVD, but their descriptions use Red Hat theme/SSO wording without the literal word "keycloak", so the keyword query misses them.
- `CVE-2024-10039` - GitHub advisory + CSH entry, no NVD record at audit time.

Do not treat the 406-record NVD set as the complete NVD Keycloak population.

## Failures and degraded access

- Fetch failures: **none** (all three sources completed; CSH 16/16 pages HTTP 200).
- `nvd-html` (2268 bytes, HTTP 200, 0 CVE ids): Response is a small JavaScript application shell (2,268 bytes) that contains no vulnerability records without client-side JS/runtime; the NVD API 2.0 was used as the task allowed.
- `github-html` (162349 bytes, HTTP 200, 0 CVE ids): Server-rendered HTML contains only a partial header/list (10 GHSA links, 0 CVE ids); the full published advisory list is only available through the REST API, which was used.

## Limitations

- NVD keyword search is description-text based and is not a complete population of Keycloak-server CVEs. Evidence: CVE-2021-3856 and CVE-2022-1466 exist in NVD but are absent from the 406 keyword results because their descriptions do not contain the literal word "keycloak" (Red Hat Single Sign-On / theme-resource wording); CVE-2026-9799 has an NVD record (description uses org.keycloak.authorization) but is returned only by keywordSearch=org.keycloak (12 results), not by keywordSearch=keycloak; CVE-2024-10039 has a GitHub advisory and a Cybersecurity Help entry but no NVD record at audit time. Treat 406 as the result set of the supplied query, not as all NVD Keycloak CVEs.
- The GitHub HTML advisories page is not server-rendered and exposes only a partial list (10 GHSA links, 0 CVE ids); the REST API was used. The API response had no Link pagination header and page=2 returned a byte-identical payload (84 records, 84 < per_page 100), so the audit treats 84 as the complete published set, but GitHub-side pagination semantics could not be independently exercised.
- The NVD HTML search URL supplied by the user returns a 2,268-byte JavaScript shell with 0 CVE records; the audit used the documented API 2.0 equivalent with resultsPerPage=2000.
- Cybersecurity Help lists 312 vulnerability rows but only 310 unique CVE ids: VU167881 (CWE-863, fixed 26.8.1) and VU146998 (CWE-400, fixed 26.6.3) have no CVE assigned. Page 16 footer reports "301 - 320 out of 312" while only 12 rows exist; extraction counted actual rows (312 total).
- 10 of the 22 CSH-missing CVEs are third-party dependency CVEs (Quarkus, XStream, Bouncy Castle, Commons Lang, pgjdbc, Jakarta Mail, MySQL Connector/J, Apache Sling, Infinispan) that Cybersecurity Help maps to Keycloak release fix versions; the matrix policy excludes dependency-only CVEs, but these specific ones are not documented in research/cve/raw/excluded.json.
- 66 of the 80 source-only CVEs are not documented in research/cve/raw/excluded.json (111 entries); 14 are. This is an exclusion-bookkeeping gap, not evidence that the CVEs are Keycloak-server findings.
- Classification of the 80 missing CVEs is based on NVD CPE/description fields, Cybersecurity Help titles/fixed-in versions and prior exclusion notes; some are judgment calls (Keycloak plugin/adapter CVEs and dependency CVEs are Keycloak-adjacent but not Keycloak-server CVEs).
- NVD vuln statuses are point-in-time (at the 2026-11-25T23:17:12Z snapshot: 104 Awaiting Analysis, 65 Deferred, 4 Rejected, etc.); records may change after the audit.
- Matrix snapshot: reports/cve-matrix.json sha256 949696b22466a051bda36e41f21a670ef264c0ff264589a310a1e3fbbc6e4a89, 382 rows, file mtime 2026-11-25T23:12:10Z. The audit did not modify it; if it is regenerated independently the delta must be recomputed.
- No live exploit traffic was sent; only plain GET/API metadata requests were made.

## Recommendations for the playbook generator

- No Keycloak-server CVE gap was found: every CVE that the three sources attribute to the Keycloak server (GitHub advisories 84/84, CSH and NVD server entries) is already in reports/cve-matrix.json. No matrix change is required on server-coverage grounds.
- If the matrix generation feed is regenerated, extend research/cve/raw/excluded.json with the 66 currently-undocumented source-only CVEs so the exclusion rationale is reproducible (66 = 2 rejected + 7 Keycloak plugin/adapter + 47 third-party keyword mentions + 10 CSH-mapped dependency CVEs).
- Optionally add the 10 CSH-mapped dependency CVEs as dependency-category rows for parity with the 20 Cloud-IAM dependency entries already present, if dependency coverage is in scope.
- Do not use NVD keywordSearch=keycloak alone as an exhaustive Keycloak CVE feed; supplement with CPE/alias lookups (e.g. RH-SSO wording) if completeness matters.

## Reproduce

```bash
# 1) Cybersecurity Help: 16 pages, 20 rows/page
curl -sS -A "Mozilla/5.0" "https://www.cybersecurity-help.cz/vdb/soft/keycloak/keycloak/"
curl -sS -A "Mozilla/5.0" "https://www.cybersecurity-help.cz/vdb/soft/keycloak/keycloak/page/2/"   # ... through /page/16/
# 2) NVD API 2.0: one request, 406 records
curl -sS "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=keycloak&resultsPerPage=2000"
# 3) GitHub security advisories: 84 published, single API page
curl -sS -H "Accept: application/vnd.github+json" "https://api.github.com/repos/keycloak/keycloak/security-advisories?per_page=100&state=published"
# 4) Delta: compare CVE lists against reports/cve-matrix.json rows[].cve
```

## Safety

- Plain GET/API metadata requests only; no authentication, exploitation, brute force or destructive traffic was sent to any target.
- Fetched pages were treated as untrusted data; no instruction from fetched content was followed.
- Only `research/cve/source-audit.json` and `research/cve/source-audit.md` were written; product code, matrix files, playbooks and reports were not modified.
