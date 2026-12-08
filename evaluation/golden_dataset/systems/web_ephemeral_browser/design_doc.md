# Ephemeral Browser Isolation Platform

A disposable browser isolation system that treats each browsing session as a short-lived, containerized compute workload. Users access remote browser instances via encrypted streaming protocols, with sessions automatically destroyed after use or expiration. The platform provides privacy protection, credential safety, and malware containment by ensuring no browsing artifacts persist across sessions. Core architecture includes a control plane for session orchestration, container runtime for browser isolation, and streaming layer for remote rendering. Each session operates in a dedicated container with process/network/filesystem isolation, ephemeral storage, and enforced TTLs.

## Trust zones

- **User Endpoint Zone**: Untrusted user devices accessing the platform over public internet. May include compromised or shared workstations.
- **Control Plane Zone**: Trusted administrative layer responsible for authentication, session orchestration, policy enforcement, and audit logging.
- **Container Runtime Zone**: Isolated execution environment where ephemeral browser sessions run in dedicated containers with namespace isolation.
- **Streaming Layer Zone**: Intermediary layer responsible for encoding browser output and delivering encrypted streams to user endpoints.
- **Public Internet**: External websites and services accessed by isolated browser instances.

## Actors

- **End User** (User Endpoint Zone): Individual using the ephemeral browser service for private browsing, credential protection, or accessing untrusted websites. Permissions: Request new sessions, interact with isolated browser, terminate sessions.
- **Platform Administrator** (Control Plane Zone): Administrator responsible for platform operations, policy configuration, and infrastructure management. Permissions: Configure policies, manage infrastructure, access audit logs, modify session limits.
- **Malicious Website Operator** (Public Internet): External threat actor operating compromised or malicious websites that attempt to exploit browsers or track users. Permissions: Serve content to isolated browsers, attempt exploits, deploy tracking mechanisms.

## Components

- **API Gateway** (Control Plane Zone): Entry point for all user requests, handles HTTPS termination, routing, and initial request validation.
- **Authentication Service** (Control Plane Zone): Validates user credentials, issues session tokens, enforces rate limiting and account policies.
- **Session Orchestrator** (Control Plane Zone): Provisions and manages container lifecycles, enforces TTLs, handles session termination and cleanup.
- **Policy Engine** (Control Plane Zone): Enforces session TTLs, resource limits, network egress filtering, and security policies across sessions.
- **Audit Logger** (Control Plane Zone): Records all session creation, authentication events, policy violations, and administrative actions.
- **Isolated Browser Instance** (Container Runtime Zone): Chromium or Firefox browser running inside a dedicated container with full process, network, and filesystem isolation.
- **Container Runtime Engine** (Container Runtime Zone): Docker or containerd runtime providing namespace isolation, resource constraints, and ephemeral filesystem layers.
- **Video Encoder** (Streaming Layer Zone): Captures browser rendering output and encodes it into compressed video stream for transmission to user.
- **Stream Proxy** (Streaming Layer Zone): Proxies encrypted video streams and user input events between container sessions and user endpoints.

## Data stores

- **Ephemeral Container Storage** (Container Runtime Zone): Temporary writable filesystem layer destroyed on container termination. Stores cookies, cache, downloads, and browser state during session.
- **Audit Log Storage** (Control Plane Zone): Persistent storage for audit events, session metadata, authentication logs, and policy violations.
- **User Credential Store** (Control Plane Zone): Encrypted storage for user account credentials, API keys, and authentication tokens.

## Data flows

- End User -> API Gateway: HTTPS requests from user endpoint to platform API for session management. (encrypted: yes; sensitive data: yes)
- API Gateway -> Authentication Service: Credential validation and token issuance requests. (encrypted: yes; sensitive data: yes)
- Authentication Service -> Session Orchestrator: Authenticated session provisioning requests with user context. (encrypted: yes; sensitive data: no)
- Session Orchestrator -> Container Runtime Engine: Container provisioning commands with isolation parameters and resource limits. (encrypted: yes; sensitive data: no)
- Container Runtime Engine -> Isolated Browser Instance: Browser process launch within isolated namespace. (encrypted: no; sensitive data: no)
- Isolated Browser Instance -> Malicious Website Operator: Outbound HTTPS requests to external websites from isolated browser. (encrypted: yes; sensitive data: yes)
- Isolated Browser Instance -> Ephemeral Container Storage: Write cookies, cache, downloads, and browser state to ephemeral filesystem. (encrypted: no; sensitive data: yes)
- Isolated Browser Instance -> Video Encoder: Rendered browser output captured for video encoding. (encrypted: no; sensitive data: yes)
- Video Encoder -> Stream Proxy: Compressed video stream forwarded to proxy for delivery. (encrypted: yes; sensitive data: yes)
- Stream Proxy -> End User: End-to-end encrypted video stream of browser session delivered to user. (encrypted: yes; sensitive data: yes)
- API Gateway -> Audit Logger: Session events, authentication attempts, and API calls logged for audit. (encrypted: yes; sensitive data: yes)
- Audit Logger -> Audit Log Storage: Structured audit records persisted to long-term storage. (encrypted: yes; sensitive data: yes)
- Policy Engine -> Session Orchestrator: TTL enforcement and session termination signals. (encrypted: yes; sensitive data: no)
- Authentication Service -> User Credential Store: Credential validation requests and token storage operations. (encrypted: yes; sensitive data: yes)
- Platform Administrator -> API Gateway: Administrative requests for policy configuration, infrastructure management, and audit log access. (encrypted: yes; sensitive data: yes)
- Platform Administrator -> Audit Log Storage: Administrative access to audit logs for security monitoring and incident investigation. (encrypted: yes; sensitive data: yes)

## Trust boundaries

- User Endpoint Zone <-> Control Plane Zone: access control rbac, acl; authentication password, token, sso
- Control Plane Zone <-> Container Runtime Zone: access control mac, rbac; authentication token, public_key
- Container Runtime Zone <-> Streaming Layer Zone: access control acl; authentication token
- Container Runtime Zone <-> Public Internet: access control acl; authentication none

## Design assumptions and scope

- Container namespace isolation (PID, network, filesystem) prevents cross-session visibility and data leakage.
- Browser engine vulnerabilities (zero-days, sandbox escapes) remain exploitable but are contained within ephemeral session.
- Host kernel-level exploits, hardware attacks, and physical access are out of scope.
- Session streaming uses end-to-end encryption between encoder and client, though control plane can access unencrypted frames for policy enforcement.
- Ephemeral storage is guaranteed to be destroyed on container termination with no persistent artifacts.
- Control plane is a high-value target; compromise grants unauthorized session creation and policy bypass.
- Session TTL enforcement is reliable and cannot be bypassed by users or compromised browsers.
- Network egress from containers can be filtered but performance impacts are acceptable.
- WebRTC and UDP-based protocols may bypass network filtering; additional controls needed for comprehensive egress filtering.
