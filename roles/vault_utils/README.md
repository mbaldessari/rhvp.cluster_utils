# Role Name

Bunch of utilities to manage the vault inside k8s imperatively

## Requirements

ansible-galaxy collection install kubernetes.core (formerly known as community.kubernetes)

## Role Variables

Defaults as to where the values-secret.yaml file is and the two ways to connect to a kubernetes cluster
(KUBECONFIG and ~/.kube/config respectively):

```yaml
values_secret: "{{ lookup('env', 'HOME') }}/values-secret.yaml"
kubeconfig: "{{ lookup('env', 'KUBECONFIG') }}"
kubeconfig_backup: "{{ lookup('env', 'HOME') }}/.kube/config"
```

Default values for vault configuration:

```yaml
vault_ns: "vault"
vault_pod: "vault-0"
vault_hub: "hub"
vault_hub_kubernetes_host: https://$KUBERNETES_PORT_443_TCP_ADDR:443
# Needs extra escaping due to how it gets injected via shell in the vault
vault_hub_capabilities: '[\\\"read\\\"]'
vault_base_path: "secret"
vault_path: "{{ vault_base_path }}/{{ vault_hub }}"
vault_hub_ttl: "15m"
vault_pki_max_lease_ttl: "8760h"
# "external-secrets" is the namespace when using the downstream openshift-external-secrets chart
external_secrets_ns: golang-external-secrets
# "ocp-external-secrets" is the service account name when using the downstream openshift-external-secrets chart
external_secrets_sa: golang-external-secrets
unseal_secret: "vaultkeys"
unseal_namespace: "imperative"
vault_jwt_config: false
```

## Vault JWT authentication

JWT auth lets workloads authenticate to Vault with OIDC discovery (for example SPIFFE JWT
SVIDs validated against an in-cluster SPIRE OIDC provider, or an external IdP). The tasks
in `vault_jwt.yaml` run when `vault_jwt_config` is `true` (Ansible tag: `vault_jwt`).

### Extra vars from the pattern

Several JWT settings are not role defaults. Validated Patterns passes them from pattern
Helm values (for example `overrides/values-vault-jwt.yaml`) as **extra vars** when this role
runs, the same way as `oidc_discovery_url`:

| Extra var | Required | Role |
| --- | --- | --- |
| `oidc_discovery_url` | Yes (when JWT config is enabled) | OIDC discovery document URL for Vault JWT auth |
| `default_role` | No | Default JWT role name in Vault (defaults to `default` in tasks) |
| `oidc_discovery_ca_pem` | No | PEM trust bundle for TLS to `oidc_discovery_url`; see below |
| `vault_jwt_policies` | No | List of `{name, policy}` entries written to Vault |
| `vault_jwt_roles` | No | JWT roles applied via `vault_jwt_roles.yaml` |

Enable JWT handling in pattern values with `vault_jwt_config: true` (role default is `false`).

### Workflow

1. **Enable JWT auth** on Vault if it is not already enabled.
2. **Check reachability** of `oidc_discovery_url` from the Vault pod (`/.well-known/openid-configuration`).
3. **Read current JWT config** from Vault and decide whether an update is needed. Configuration is
   rewritten when JWT auth was just enabled, discovery config is missing, or
   `oidc_discovery_url` / `default_role` differ from what is stored in Vault.
4. **Build a CA bundle** for TLS verification of the discovery endpoint:
   - If the `oidc_discovery_ca_pem` extra var is set, use that material.
   - Otherwise read the OpenShift service CA from ConfigMap `openshift-service-ca.crt` in
     `vault_ns` (key `service-ca.crt`). OpenShift injects this ConfigMap into every namespace;
     it is the correct trust anchor for in-cluster `*.svc` endpoints.
5. **Write the bundle** into the Vault pod and run `vault write auth/jwt/config` with
   `oidc_discovery_url`, `default_role`, and `oidc_discovery_ca_pem` (Vault API field).
6. **Apply policies and roles** from `vault_jwt_policies` and `vault_jwt_roles`.

### OIDC discovery CA (`oidc_discovery_ca_pem`)

Vault must trust the TLS certificate presented by the host in `oidc_discovery_url` when it
fetches OIDC metadata. Pass `oidc_discovery_ca_pem` as an extra var (same mechanism as
`oidc_discovery_url`) when the OpenShift service CA is not the right trust anchor—external IdP,
corporate PKI, or TLS terminated with a private CA in front of the discovery URL.

If you omit `oidc_discovery_ca_pem` or pass an empty string, the role uses the OpenShift
service CA from `openshift-service-ca.crt` in `vault_ns`.

| `oidc_discovery_ca_pem` extra var | Trust used for discovery TLS |
| --- | --- |
| Omitted or empty | OpenShift service CA from `openshift-service-ca.crt` in `vault_ns` |
| Single PEM string | That certificate or bundle (multiline YAML with `\|`) |
| List of PEM strings | Certificates concatenated in order (multiple CAs or chain members) |

**In-cluster OIDC** — pattern override with discovery URL only (SPIRE example):

```yaml
vault_jwt_config: true
vault_jwt_policies:
  - name: apps-qtodo-jwt-secret
    policy: |
      path "secret/data/apps/qtodo/*" {
        capabilities = ["read"]
      }
vault_jwt_roles:
  - name: qtodo
    audience: https://keycloak.apps.example.com/realms/ztvp
    subject: spiffe://apps.example.com/ns/qtodo/sa/qtodo
    policies:
      - apps-qtodo-jwt-secret
oidc_discovery_url: https://spire-spiffe-oidc-discovery-provider.zero-trust-workload-identity-manager.svc.cluster.local
```

**External OIDC** — add `oidc_discovery_ca_pem` next to `oidc_discovery_url` in the same values file:

```yaml
vault_jwt_config: true
oidc_discovery_url: https://idp.example.com
default_role: default
oidc_discovery_ca_pem: |
  -----BEGIN CERTIFICATE-----
  MIIDXTCCAkWgAwIBAgIJAKZ...
  -----END CERTIFICATE-----
vault_jwt_policies: []
vault_jwt_roles: []
```

**Multiple CAs** — list form in pattern values:

```yaml
oidc_discovery_url: https://idp.example.com
oidc_discovery_ca_pem:
  - |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
  - |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
```

Changing only `oidc_discovery_ca_pem` does not trigger a JWT config update if `oidc_discovery_url`
and `default_role` are unchanged. After rotating a custom CA, change one of those temporarily,
or update `auth/jwt/config` on Vault manually, so the new bundle is applied.

## Dependencies

This relies on [kubernetes.core](https://docs.ansible.com/ansible/latest/collections/kubernetes/core/k8s_module.html)

## Vault out of the box configuration

This role configures four secret paths in vault:

1. `secret/global` - Any secret under this path is accessible in read-only only to all clusters known to ACM (hub and spokes)
2. `secret/hub` - Any secret under this path is accessible in read-only only to the ACM hub cluster
3. `secret/<fqdn.of.spoke.cluster>` - Any secret under this path is accessible in read-only only to the spoke cluster
4. `secret/pushsecrets` - Any secret here can be accessed in read and write mode to all clusters known to ACM. This area can
   be used with ESO's `PushSecrets` so you can push an existing secret from one namespace, to the vault under this path and
   then it can be retrieved by an `ExternalSecret` either in a different namespace *or* from an entirely different cluster.

## Values secret file format

Currently this role supports three formats: version 1.0 (which is the assumed
default when not specified), version 2.0, and version 3.0. Version 2.0 is more
featureful and supports generating secrets directly into the vault and also prompting
the user for a secret. Version 3.0 provides a simplified syntax with instruction-based
field definitions and improved policy management.

By default, the first file that will looked up is
`~/.config/hybrid-cloud-patterns/values-secret-<patternname>.yaml`, then
`~/.config/validated-patterns/values-secret-<patternname>.yaml`,
`~/values-secret-<patternname>.yaml` and should that not exist it will look for
`~/values-secret.yaml`.
The paths can be overridden by setting the environment variable `VALUES_SECRET` to the path of the
secret file.

The values secret YAML files can be encrypted with `ansible-vault`. If the role detects they are encrypted, the password to
decrypt them will be prompted when needed.

### Version 3.0

Version 3.0 introduces a simplified syntax with instruction-based field definitions. Here's an example of a version 3.0 file:

```yaml
version: "3.0"

# Secret store type (optional, defaults to "vault")
secretstore: "vault"

# Global settings (optional)
settings:
  targets: ["hub", "spoke1"]  # Default targets for all secrets

# Password generation policies (optional)
policies:
  basic:
    length: 16
    charset: "alphanumeric"  # Options: alphanumeric, alphanumeric_symbols, all
  medium:
    length: 20
    charset: "alphanumeric_symbols"
  strong:
    length: 32
    charset: "all"
  # You can also use raw vault policy format:
  custom: |
    length=10
    rule "charset" { charset = "abcdefghijklmnopqrstuvwxyz" min-chars = 1 }

# Secrets configuration
secrets:
  database:
    username: "dbuser"  # Static value
    password: "generate:strong"  # Generate using 'strong' policy
    ca_cert: "file://path/to/ca.crt"  # Load file content as-is
    binary_cert: "file+base64://path/to/cert.p12"  # Load file and base64 encode
    admin_password: "prompt:Enter admin password"  # Prompt user for input
    debug_config:  # Optional field using object syntax
      value: "file://path/to/debug-config.json"
      optional: true

  api-config:
    targets: ["spoke1"]  # Override global targets for this secret
    endpoint: "https://api.example.com"
    token: "generate:medium"
    config_file: "file+base64://path/to/config.json"
    ssl_cert:  # Optional certificate
      value: "file+base64://path/to/ssl-cert.pem"
      optional: true

  aws:
    access_key: "ini://~/.aws/credentials:default:aws_access_key_id"
    secret_key: "ini://~/.aws/credentials:default:aws_secret_access_key"
    region: "ini://~/.aws/config:region"  # Uses default section
    optional_profile:  # Optional field - skipped if not found
      value: "ini://~/.aws/config:default:profile"
      optional: true
```

#### Configuration Options

**secretstore** (optional): Specifies the type of secrets storage backend. Defaults to `"vault"`. Supported values: `vault`, `kubernetes`, `aws-secrets-manager`.

#### Quick Examples

**Vault Secret Store:**
```yaml
version: "3.0"
secretstore: "vault"
secrets:
  database:
    username: "dbuser"
    password: "generate:strong"
    ca_cert: "file://path/to/ca.crt"
```

**Kubernetes Secret Store:**
```yaml
version: "3.0"
secretstore: "kubernetes"
secrets:
  database:
    namespaces: ["app-namespace"]
    type: "Opaque"
    username: "dbuser"
    password: "prompt:Enter password"
```

**AWS Secrets Manager:**
```yaml
version: "3.0"
secretstore: "aws-secrets-manager"
awsConfig:
  region: "us-east-1"
  profile: "default"
  prefix: "myapp/prod/"
  defaultTags:
    Environment: "production"
    ManagedBy: "validated-patterns"
secrets:
  database:
    secretName: "rds/credentials"
    description: "Database credentials"
    username: "dbuser"
    password: "prompt:Enter password"
```

#### Field Instructions

Version 3.0 uses instruction-based field definitions with the following formats:

- **Static values**: Direct string, number, or boolean values
- **`file://path`**: Load file content as plain text
- **`file+base64://path`**: Load file content and base64 encode it (ideal for binary files)
- **`ini://path:section:key`**: Load value from INI file (e.g., `ini://~/.aws/credentials:default:aws_access_key_id`)
- **`ini://path:key`**: Load value from INI file using default section (e.g., `ini://~/.aws/config:region`)
- **`generate:policy_name`**: Generate password using specified policy
- **`prompt:message`**: Prompt user for input during execution

#### Optional Fields

Any field can be marked as optional using the object syntax. Optional fields will be skipped if they fail to process (e.g., file not found, INI key missing):

```yaml
secrets:
  myapp:
    # Required field - will fail if file doesn't exist
    required_cert: "file://path/to/cert.pem"

    # Optional field - will be skipped if file doesn't exist
    optional_config:
      value: "file://path/to/optional-config.json"
      optional: true

    # Optional INI value - skipped if key is missing
    debug_level:
      value: "ini://~/.config/app.ini:debug:level"
      optional: true

    # Optional prompt - skipped if user cancels
    optional_token:
      value: "prompt:Enter optional API token (or press Enter to skip)"
      optional: true
```

The `optional: true` flag tells the system to gracefully handle failures and continue processing other fields. Required fields (without the `optional` flag) will still cause the entire operation to fail if they cannot be processed.

#### Policy Definitions

Policies support simplified configuration with three charset options:
- `alphanumeric`: Letters and numbers only
- `alphanumeric_symbols`: Letters, numbers, and basic symbols (!@#%^&*)
- `all`: Letters, numbers, and extended symbols

#### Kubernetes Secret Store

Version 3.0 also supports a `kubernetes` secret store that creates standard Kubernetes secrets instead of storing in Vault:

```yaml
version: "3.0"
secretstore: "kubernetes"

# Simple global settings (optional)
settings:
  namespace: "validated-patterns-secrets"  # Default namespace if not specified per secret

secrets:
  database:
    namespaces: "app-namespace"  # Single namespace
    type: "Opaque"              # Optional, defaults to "Opaque"
    labels:
      environment: "production"
      component: "database"
    annotations:
      database.io/connection-pool: "enabled"
    username: "dbuser"                                    # Static value
    password: "prompt:Enter database password"           # User prompt (no generate: support)
    ca_cert: "file://path/to/ca.crt"                    # File content
    binary_cert: "file+base64://path/to/cert.p12"       # Base64-encoded file
    debug_config:                                        # Optional field
      value: "file://path/to/debug-config.json"
      optional: true

  docker-registry:
    namespaces: ["default", "app1", "app2", "ci-cd"]    # Multiple namespaces
    type: "kubernetes.io/dockerconfigjson"
    labels:
      registry: "production"
    .dockerconfigjson: "file+base64://~/.docker/config.json"

  tls-wildcard:
    namespaces: ["ingress-nginx", "istio-system"]
    type: "kubernetes.io/tls"
    labels:
      cert-type: "wildcard"
    tls.crt: "file://path/to/wildcard.crt"
    tls.key: "file://path/to/wildcard.key"

  # Uses default namespace from settings.namespace
  shared-config:
    # No namespaces specified = uses settings.namespace
    labels:
      shared: "true"
    api_key: "ini://~/.config/app.ini:default:api_key"
```

**Key differences for Kubernetes secret store:**

- **`namespaces`**: Accepts string or array of namespace(s) where secrets will be created
- **`type`**: Kubernetes secret type (defaults to "Opaque")
- **`labels`** and **`annotations`**: Standard Kubernetes metadata
- **No `generate:` instructions**: Use `prompt:` instead for sensitive values
- **No `targets`**: Use `namespaces` to specify where secrets are created
- **No `policies`**: Password generation not supported

#### AWS Secrets Manager Secret Store

Version 3.0 also supports an `aws-secrets-manager` secret store that creates secrets in AWS Secrets Manager:

```yaml
version: "3.0"
secretstore: "aws-secrets-manager"

# AWS-specific configuration
awsConfig:
  region: "us-east-1"
  profile: "default"
  prefix: "myapp/prod/"

  defaultKmsKeyId: "alias/aws/secretsmanager"
  defaultTags:
    Environment: "production"
    ManagedBy: "validated-patterns"

  # Cross-region replication (optional)
  replicationRegions:
    - region: "us-west-2"
      kmsKeyId: "alias/aws/secretsmanager"

secrets:
  database:
    secretName: "rds/credentials"          # Custom secret name
    description: "Database credentials"
    tags:
      Application: "myapp"
      Component: "database"
    username: "dbuser"
    password: "prompt:Enter database password"
    host: "ini://~/.config/db.ini:default:host"
    ssl_cert:                                            # Optional certificate
      value: "file+base64://path/to/ssl-cert.pem"
      optional: true

  api-config:
    # Uses prefix: myapp/prod/api-config
    description: "API configuration"
    kmsKeyId: "alias/custom-encryption-key"  # Override default KMS key
    endpoint: "https://api.example.com"
    token: "prompt:Enter API token"
    config: "file+base64://path/to/config.json"

  auto-rotate-secret:
    secretName: "rds/auto-rotate"
    description: "Auto-rotating database secret"
    automaticRotation:
      enabled: true
      rotationSchedule: "rate(30 days)"
      rotationLambdaArn: "arn:aws:lambda:us-east-1:123456789012:function:SecretsManagerRotation"
    username: "autouser"
    password: "prompt:Enter initial password"
```

**Key features for AWS Secrets Manager secret store:**

- **`secretName`**: Custom secret name (defaults to YAML key)
- **`description`**: Human-readable description for the secret
- **`kmsKeyId`**: Custom KMS key for encryption (overrides default)
- **`tags`**: AWS tags merged with default tags from `awsConfig`
- **`automaticRotation`**: AWS automatic rotation configuration
- **Cross-region replication**: Configured in `awsConfig.replicationRegions`
- **No `generate:` instructions**: Use `prompt:` instead for sensitive values

**AWS Configuration Options:**

- **`region`**: AWS region for secrets
- **`profile`**: AWS CLI profile to use
- **`prefix`**: Prefix for all secret names
- **`defaultKmsKeyId`**: Default KMS key for encryption
- **`defaultTags`**: Tags applied to all secrets
- **`replicationRegions`**: Cross-region replication setup

### Version 2.0

Here is a version 2.0 example file (specifying `version: 2.0` is mandatory in this case):

```yaml
# NEVER COMMIT THESE VALUES TO GIT (unless your file only uses generated
# passwords or only points to files)

# Needed to specify the new format (missing version means old version: 1.0 by default)
version: 2.0

secretstore: vault # 'vault' is the default when omitted

# These are the vault policies to be created in the vault
# these are used when we let the vault generate the passwords
# by setting the 'onMissingValue' attribute to 'generate'
# See https://developer.hashicorp.com/vault/docs/concepts/password-policies
vaultPolicies:
  basicPolicy: |
    length=10
    rule "charset" { charset = "abcdefghijklmnopqrstuvwxyz" min-chars = 1 }
    rule "charset" { charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" min-chars = 1 }
    rule "charset" { charset = "0123456789" min-chars = 1 }

  advancedPolicy: |
    length=20
    rule "charset" { charset = "abcdefghijklmnopqrstuvwxyz" min-chars = 1 }
    rule "charset" { charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" min-chars = 1 }
    rule "charset" { charset = "0123456789" min-chars = 1 }
    rule "charset" { charset = "!@#$%^&*" min-chars = 1 }

# This is the mandatory top-level secrets entry
secrets:
  # This will create the following keys + attributes:
  # - secret/region-one/config-demo:
  #     secret: ...<generated basicPolicy secret>...
  #     secretprompt: ...<as input by the user>...
  #     secretprompt2: ...<as input by the user. If just enter is pressed it will be 'defaultvalue'>...
  #     secretfile: ...<content of the file as input by user. If just enter is pressed the file will be /tmp/ca.crt...0
  #     ca_crt: ...<content of /tmp/ca.crt>...
  #     ca_crt_b64: ...<content of /tmp/ca.crt base64-encoded before uploading to vault>...
  # - secret/snowflake.blueprints.rhecoeng.com:
  #     secret: ...<generated basicPolicy secret>...
  #     secretprompt: ...<as input by the user>...
  #     secretprompt2: ...<as input by the user. If just enter is pressed it will be 'defaultvalue'>...
  #     secretfile: ...<content of the file as input by user. If just enter is pressed the file will be /tmp/ca.crt...0
  #     ca_crt: ...<content of /tmp/ca.crt>...
  #     ca_crt_b64: ...<content of /tmp/ca.crt base64-encoded before uploading to vault>...
  - name: config-demo
    # This is the default and passes the -mount=secret option to the vault commands
    vaultMount: secret
    # These represent the paths inside the vault maint
    vaultPrefixes:
    - region-one
    - snowflake.blueprints.rhecoeng.com
    fields:
    - name: secret
      onMissingValue: generate # One of: error,generate,prompt (generate is only valid for normal secrets)
      # This override attribute is false by default. The attribute is only valid with 'generate'. If the secret already exists in the
      # vault it won't be changed unless override is set to true
      override: true
      vaultPolicy: basicPolicy
    - name: secretprompt
      value: null
      onMissingValue: prompt # when prompting for something you need to set either value: null or path: null as
                             # we need to know if it is a secret plaintext or a file path
      description: "Please specify the password for application ABC"
    - name: secretprompt2
      value: defaultvalue
      # Prompt will always ask for the password even if value is set, in which case a simple enter press will confirm the default values
      onMissingValue: prompt
      description: "Please specify the API key for XYZ"
    - name: secretprompt3
      onMissingValue: generate
      vaultPolicy: validatedPatternDefaultPolicy  # This is an always-existing hard-coded policy
    - name: secretfile
      path: /tmp/ca.crt
      onMissingValue: prompt
      description: "Insert path to Certificate Authority"
    - name: ca_crt
      path: /tmp/ca.crt
      onMissingValue: error # One of error, prompt (for path). generate makes no sense for file
    - name: ca_crt_b64
      path: /tmp/ca.crt
      base64: true # defaults to false
      onMissingValue: prompt # One of error, prompt (for path). generate makes no sense for file

  - name: config-demo2
    vaultPrefixes:
    - region-one
    - snowflake.blueprints.rhecoeng.com
    fields:
    - name: ca_crt2
      path: /tmp/ca.crt # this will be the default shown when prompted
      description: "Specify the path for ca_crt2"
      onMissingValue: prompt # One of error, prompt (for path). generate makes no sense for file
    - name: ca_crt
      path: /tmp/ca.crt
      onMissingValue: error # One of error, prompt (for path). generate makes no sense for file

  # The following will read the ini-file at ~/.aws/credentials and place the ini_key "[default]/aws_access_key_id"
  # in the aws_access_key_id_test vault attribute in the secret/hub/awsexample path
  - name: awsexample
    fields:
    - name: aws_access_key_id_test
      ini_file: ~/.aws/credentials
      ini_section: default
      ini_key: aws_access_key_id
    - name: aws_secret_access_key_test
      ini_file: ~/.aws/credentials
      ini_key: aws_secret_access_key
```

### Version 1.0

Here is a well-commented example of a version 1.0 file:

```yaml
---
# By default when a top-level 'version: 1.0' is missing it is assumed to be '1.0'
# NEVER COMMIT THESE VALUES TO GIT

secrets:
  # These secrets will be pushed in the vault at secret/hub/test The vault will
  # have secret/hub/test with secret1 and secret2 as keys with their associated
  # values (secrets)
  test:
    secret1: foo
    secret2: bar

  # This ends up as the s3Secret attribute to the path secret/hub/aws
  aws:
    s3Secret: test-secret

# This will create the vault key secret/hub/testfoo which will have two
# properties 'b64content' and 'content' which will be the base64-encoded
# content and the normal content respectively
files:
  testfoo: ~/ca.crt
# These secrets will be pushed in the vault at secret/region1/test The vault will
# have secret/region1/test with secret1 and secret2 as keys with their associated
# values (secrets)
secrets.region1:
  test:
    secret1: foo1
    secret2: bar1
# This will create the vault key secret/region2/testbar which will have two
# properties 'b64content' and 'content' which will be the base64-encoded
# content and the normal content respectively
files.region2:
  testbar: ~/ca.crt
```

### Internals

Here is the rough high-level algorithm used to unseal the vault:

1. Check vault status. If vault is not initialized go to 2. If initialized go to 3.
2. Initialize vault and store unseal keys + login token inside a secret in k8s
3. Check vault status. If vault is unsealed go to 5. else to to 4.
4. Unseal the vault using the secrets read from the k8s secret
5. Configure the vault (should be idempotent)

## License

Apache

## Author Information

Michele Baldessari <michele@redhat.com>
