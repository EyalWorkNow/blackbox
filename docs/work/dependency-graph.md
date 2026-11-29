# Package dependency graph

Source: Prerequisites lines of the master plan. Tasks inside a package are ordered.

```mermaid
graph LR
  FOUND --> THREAT
  FOUND --> OSS
  THREAT --> OSS
  FOUND --> DATA
  THREAT --> DATA
  DATA --> IAM
  OSS --> IAM
  IAM --> DEVICE
  OSS --> CRYPTO
  DATA --> CRYPTO
  IAM --> CRYPTO
  DATA --> POLICY
  IAM --> POLICY
  DEVICE --> POLICY
  CRYPTO --> POLICY
  DATA --> STORAGE
  CRYPTO --> STORAGE
  STORAGE --> INGEST
  POLICY --> INGEST
  DEVICE --> DESKTOP
  CRYPTO --> DESKTOP
  POLICY --> DESKTOP
  DESKTOP --> VIEW
  INGEST --> VIEW
  VIEW --> WATER
  DATA --> POOL
  STORAGE --> POOL
  INGEST --> POOL
  POLICY --> POOL
  POOL --> ROOM
  IAM --> ROOM
  POLICY --> ROOM
  POOL --> API
  ROOM --> API
  POOL --> ADMIN
  ROOM --> ADMIN
  DEVICE --> ADMIN
  POLICY --> ADMIN
  IAM --> AUDIT
  POLICY --> AUDIT
  DATA --> AUDIT
  FOUND --> INFRA
  OSS --> INFRA
  DATA --> INFRA
  FOUND --> SUPPLY
  INFRA --> SUPPLY
  API --> QA
  ADMIN --> QA
  AUDIT --> QA
  WATER --> QA
  INFRA --> QA
  SUPPLY --> QA
  INFRA --> OPS
  AUDIT --> OPS
  CRYPTO --> OPS
  QA --> RELEASE
  OPS --> RELEASE
```
