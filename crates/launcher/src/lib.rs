//! The credential scrubber behind `guard-launch`: which environment variables
//! carry a secret, and the environment an agent session should start with.
//!
//! It keeps a secret already in the shell's environment from flowing into an
//! agent the developer starts; the credential files are guarded elsewhere.
//! It errs towards removing, but keeps variables that only name or locate a
//! credential (a profile, a region, a file path, an agent socket), because a
//! consumer still needs them: `AWS_PROFILE`, `AWS_SHARED_CREDENTIALS_FILE`,
//! `GOOGLE_APPLICATION_CREDENTIALS` and `SSH_AUTH_SOCK` stay, while
//! `AWS_SECRET_ACCESS_KEY` and `GITHUB_TOKEN` go.
//!
//! Names decide, so a secret under a name nothing here knows is passed on,
//! and so is a token given as a URL's user with no password.

use std::ffi::OsString;

/// Whole names, in upper case, that hold a secret but match no prefix, suffix
/// or substring below: the bare words, and names whose endings are too broad
/// to match alone. A `_KEY` may be public (`SUPABASE_ANON_KEY`), and a `_PWD`
/// may be a working directory.
const SECRET_EXACT: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "API_KEY",
    "ACCESS_KEY",
    "SECRET_KEY",
    "PRIVATE_KEY",
    "APIKEY",
    "ACCESSTOKEN",
    "CONNECTION_STRING",
    "OPENAI_KEY",
    "AZURE_OPENAI_KEY",
    "ANTHROPIC_KEY",
    "GEMINI_KEY",
    "FAL_KEY",
    "MYSQL_PWD",
    "SNOWSQL_PWD",
    "SNOWSQL_PROXY_PWD",
    "SSHPASS",
    "AZURE_STORAGE_KEY",
    "AZURE_BATCHAI_STORAGE_KEY",
    "VSS_NUGET_EXTERNAL_FEED_ENDPOINTS",
    "ARTIFACTS_CREDENTIALPROVIDER_EXTERNAL_FEED_ENDPOINTS",
    "YARN_NPM_AUTH_IDENT",
    "MAVEN_GPG_KEY",
    "ORG_GRADLE_PROJECT_SIGNINGKEY",
    "DOCKER_AUTH_CONFIG",
    "HELM_KUBETOKEN",
    "BW_SESSION",
    "BW_CLIENTSECRET",
    "SOPS_AGE_KEY",
    "SUPABASE_SERVICE_ROLE_KEY",
    "SECRET_KEY_BASE",
    "APP_KEY",
    "APP_PREVIOUS_KEYS",
    "AIRFLOW__CORE__FERNET_KEY",
    "SLACK_WEBHOOK_URL",
    "DISCORD_WEBHOOK_URL",
    "DD_APP_KEY",
    "GCP_SA_KEY",
    "SERVICE_ACCOUNT_KEY",
    "GOOGLE_CREDENTIALS_JSON",
    "KUBE_CONFIG_DATA",
    "DEPLOY_KEY",
];

/// A variable whose upper-cased name starts with one of these holds a secret:
/// the rest names a host, an account, a feed or a format's version.
const SECRET_PREFIXES: &[&str] = &["TF_TOKEN_", "NUGETPACKAGESOURCECREDENTIALS_", "POETRY_PYPI_TOKEN_", "OP_SESSION", "CIRCLE_OIDC_TOKEN", "AIRFLOW_CONN_"];

/// A variable whose upper-cased name ends with one of these holds a secret.
/// `_AUTH` and `_AUTHTOKEN` catch npm's configuration through the
/// environment, such as `NPM_CONFIG__AUTH` and
/// `npm_config_//registry.npmjs.org/:_authToken`.
const SECRET_SUFFIXES: &[&str] = &[
    "_TOKEN",
    "_SESSION_TOKEN",
    "_AUTH_TOKEN",
    "_AUTHTOKEN",
    "_ACCESSTOKEN",
    "_PAT",
    "_AUTH",
    "_SECRET",
    "_API_KEY",
    "_APIKEY",
    "_ACCESS_KEY",
    "_ACCESS_KEY_ID",
    "_SECRET_KEY",
    "_PRIVATE_KEY",
    "_PRIVATEKEY",
    "_SIGNING_KEY",
    "_ENCRYPTION_KEY",
    "_MASTER_KEY",
    "_LICENSE_KEY",
    "_CREDENTIALS",
    "_CREDS",
    "_PASSWORD",
    "_PASS",
    "_PASSWD",
    "_PASSPHRASE",
];

/// A variable whose upper-cased name contains one of these holds a secret,
/// wherever it falls.
const SECRET_SUBSTRINGS: &[&str] = &["PASSWORD", "PASSWD", "PASSPHRASE", "_SECRET_", "_CONNECTION_STRING"];

/// Names that only locate a credential, though they match the rules above.
const LOCATION_EXACT: &[&str] = &["GOOGLE_APPLICATION_CREDENTIALS"];
/// Names that end as a token's or a password's does, and that no credential
/// is likely to have: a pattern, or a compiler's pass.
const ORDINARY_EXACT: &[&str] = &["FILE_PAT", "EXCLUDE_PAT", "INCLUDE_PAT", "GREP_PAT", "LLVM_PASS", "PGO_PASS", "FIRST_PASS", "SECOND_PASS"];
/// Suffixes of names that only locate a credential: a path to its file.
const LOCATION_SUFFIXES: &[&str] = &["_FILE", "_PATH"];

/// Whether an environment variable of this name should be removed from an
/// agent session. Case-insensitive, because a shell may export either case.
pub fn is_credential(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if LOCATION_EXACT.contains(&upper.as_str()) || ORDINARY_EXACT.contains(&upper.as_str()) || LOCATION_SUFFIXES.iter().any(|s| upper.ends_with(s)) {
        return false;
    }
    SECRET_EXACT.contains(&upper.as_str())
        || SECRET_PREFIXES.iter().any(|s| upper.starts_with(s))
        || SECRET_SUFFIXES.iter().any(|s| upper.ends_with(s))
        || SECRET_SUBSTRINGS.iter().any(|s| upper.contains(s))
}

/// Whether a value holds a URL with a password in it, as in
/// `https://user:secret@host/`, whatever the variable is called.
pub fn has_url_password(value: &str) -> bool {
    value.match_indices("://").any(|(i, _)| {
        let rest = &value[i + 3..];
        let authority = &rest[..rest.find(['/', '?', '#', ' ', '"', '\'']).unwrap_or(rest.len())];
        authority
            .rsplit_once('@')
            .and_then(|(userinfo, _)| userinfo.split_once(':'))
            .is_some_and(|(_, password)| !password.is_empty())
    })
}

/// The result of scrubbing an environment: what an agent session keeps, and
/// the names that were removed (sorted, for a stable report).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scrubbed {
    pub kept: Vec<(OsString, OsString)>,
    pub removed: Vec<String>,
}

/// Split an environment into what an agent session keeps and the credential
/// variables removed from it. A name or value that is not UTF-8 is judged by
/// its readable part. One named in `keep`, exactly, stays whatever it holds.
/// Order of the kept variables is preserved.
pub fn scrub<I: IntoIterator<Item = (OsString, OsString)>>(env: I, keep: &[OsString]) -> Scrubbed {
    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for (name, value) in env {
        let shown = name.to_string_lossy().into_owned();
        if !keep.contains(&name) && (is_credential(&shown) || has_url_password(&value.to_string_lossy())) {
            removed.push(shown);
        } else {
            kept.push((name, value));
        }
    }
    removed.sort();
    Scrubbed { kept, removed }
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStringExt;

    use super::*;

    #[test]
    fn secrets_are_credentials_whatever_their_case() {
        for name in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_SECURITY_TOKEN",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "GH_ENTERPRISE_TOKEN",
            "NPM_TOKEN",
            "NODE_AUTH_TOKEN",
            "NPM_CONFIG__AUTH",
            "npm_config_//registry.npmjs.org/:_authToken",
            "npm_config_//npm.example.com/:_password",
            "HOMEBREW_GITHUB_API_TOKEN",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "OPENAI_KEY",
            "DOCKER_PASSWORD",
            "MYSQL_ROOT_PASSWORD",
            "GPG_PASSPHRASE",
            "VAULT_TOKEN",
            "MY_SERVICE_PRIVATE_KEY",
            "CF_API_TOKEN",
            "AZURE_CREDENTIALS",
            "TOKEN",
            "SECRET",
        ] {
            assert!(is_credential(name), "{name} should be a credential");
            assert!(is_credential(&name.to_ascii_lowercase()), "{name} lower-cased too");
        }
    }

    #[test]
    fn config_and_location_variables_are_kept() {
        for name in [
            "PATH",
            "HOME",
            "USER",
            "SHELL",
            "TERM",
            "LANG",
            "AWS_PROFILE",
            "AWS_REGION",
            "AWS_DEFAULT_REGION",
            "AWS_CONFIG_FILE",
            "AWS_SHARED_CREDENTIALS_FILE",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "DOCKER_PASSWORD_FILE",
            "SSH_AUTH_SOCK",
            "GIT_SSH_COMMAND",
            "NODE_EXTRA_CA_CERTS",
            "npm_config_cache",
            "GPG_TTY",
        ] {
            assert!(!is_credential(name), "{name} should be kept");
        }
    }

    /// Names tools document for a secret that the shared endings miss.
    #[test]
    fn secrets_a_tool_names_its_own_way_are_credentials() {
        for name in [
            "MYSQL_PWD",
            "SNOWSQL_PWD",
            "SNOWSQL_PROXY_PWD",
            "SSHPASS",
            "RABBITMQ_DEFAULT_PASS",
            "RCLONE_CONFIG_PASS",
            "AZURE_STORAGE_KEY",
            "AZURE_BATCHAI_STORAGE_KEY",
            "AZURE_STORAGE_CONNECTION_STRING",
            "HELM_DRIVER_SQL_CONNECTION_STRING",
            "CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_DB",
            "AZURE_DEVOPS_EXT_PAT",
            "CR_PAT",
            "SYSTEM_ACCESSTOKEN",
            "VSS_NUGET_ACCESSTOKEN",
            "VSS_NUGET_EXTERNAL_FEED_ENDPOINTS",
            "ARTIFACTS_CREDENTIALPROVIDER_EXTERNAL_FEED_ENDPOINTS",
            "NuGetPackageSourceCredentials_Contoso",
            "TF_TOKEN_app_terraform_io",
            "POETRY_PYPI_TOKEN_PYPI",
            "YARN_NPM_AUTH_IDENT",
            "MAVEN_GPG_KEY",
            "ORG_GRADLE_PROJECT_signingKey",
            "CIRCLE_OIDC_TOKEN_V2",
            "CIRCLE_OIDC_TOKEN_V3",
            "DOCKER_AUTH_CONFIG",
            "HELM_KUBETOKEN",
            "OP_SESSION",
            "OP_SESSION_my",
            "BW_SESSION",
            "BW_CLIENTSECRET",
            "SOPS_AGE_KEY",
            "SUPABASE_SERVICE_ROLE_KEY",
            "SUPABASE_SECRET_KEYS",
            "RAILS_MASTER_KEY",
            "LITELLM_MASTER_KEY",
            "SECRET_KEY_BASE",
            "APP_KEY",
            "APP_PREVIOUS_KEYS",
            "AIRFLOW__CORE__FERNET_KEY",
            "AIRFLOW_CONN_MY_PROD_DB",
            "NEW_RELIC_LICENSE_KEY",
            "SLACK_WEBHOOK_URL",
            "DISCORD_WEBHOOK_URL",
            "DD_APP_KEY",
            "GCP_SA_KEY",
            "SERVICE_ACCOUNT_KEY",
            "GOOGLE_CREDENTIALS_JSON",
            "KUBE_CONFIG_DATA",
            "DEPLOY_KEY",
            "AZURE_OPENAI_KEY",
            "CONNECTION_STRING",
            "APIKEY",
            "ACCESSTOKEN",
            "TEST_PASS",
            "SRC_PAT",
            "FAL_KEY",
            "API_KEY",
            "SECRET_KEY",
            "ACCESS_KEY",
            "PRIVATE_KEY",
        ] {
            assert!(is_credential(name), "{name} should be a credential");
            assert!(is_credential(&name.to_ascii_lowercase()), "{name} lower-cased too");
        }
    }

    /// Names that share a word with a secret's and hold none.
    #[test]
    fn names_that_only_look_like_a_secrets_are_kept() {
        for name in [
            "KEYBOARD_LAYOUT",
            "TOKENIZERS_PARALLELISM",
            "GIT_AUTHOR_NAME",
            "GIT_AUTHOR_EMAIL",
            "GIT_ASKPASS",
            "SSH_ASKPASS",
            "SUDO_ASKPASS",
            "PWD",
            "OLDPWD",
            "INIT_CWD",
            "ORIGINAL_PWD",
            "PGPASSFILE",
            "SOPS_AGE_KEY_FILE",
            "SOPS_AGE_KEY_CMD",
            "SOPS_AGE_RECIPIENT",
            "ANSIBLE_VAULT_PASSWORD_FILE",
            "WRANGLER_HTTPS_KEY_PATH",
            "CLAUDE_CODE_CLIENT_KEY",
            "MAVEN_GPG_KEY_FINGERPRINT",
            "DOCKER_CONFIG",
            "DOCKER_HOST",
            "KUBECONFIG",
            "TF_LOG",
            "OP_ACCOUNT",
            "OP_CONNECT_HOST",
            "BW_CLIENTID",
            "SUPABASE_URL",
            "SUPABASE_ANON_KEY",
            "SUPABASE_PUBLISHABLE_KEYS",
            "STRIPE_PUBLISHABLE_KEY",
            "SSH_PUBLIC_KEY",
            "CACHE_KEY",
            "LOCAL_STORAGE_KEY",
            "PUSHER_APP_KEY",
            "WEBHOOK_URL",
            "AIRFLOW_HOME",
            "POETRY_VIRTUALENVS_IN_PROJECT",
            "YARN_NPM_REGISTRY_SERVER",
            "NUGET_PACKAGES",
            "PASSENGER_APP_ENV",
            "FILE_PAT",
            "EXCLUDE_PAT",
            "INCLUDE_PAT",
            "GREP_PAT",
            "LLVM_PASS",
            "PGO_PASS",
            "FIRST_PASS",
            "SECOND_PASS",
            "SSH_KEY",
            "SSH_KEY_PATH",
            "CI_BYPASS",
            "MAX_THINKING_TOKENS",
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS",
            "CLAUDE_CODE_API_KEY_HELPER_TTL_MS",
        ] {
            assert!(!is_credential(name), "{name} should be kept");
            assert!(!is_credential(&name.to_ascii_lowercase()), "{name} lower-cased too");
        }
    }

    /// What an agent signs in to its model with goes when it is a key or a
    /// token by name; what only says where and how to reach it stays.
    #[test]
    fn an_agents_own_settings_are_judged_as_before() {
        for name in ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY", "CODEX_API_KEY", "GEMINI_API_KEY"] {
            assert!(is_credential(name), "{name}");
        }
        for name in [
            "ANTHROPIC_BASE_URL",
            "ANTHROPIC_MODEL",
            "ANTHROPIC_CUSTOM_HEADERS",
            "CLAUDE_CODE_USE_BEDROCK",
            "CLAUDE_CONFIG_DIR",
            "CODEX_HOME",
            "OPENAI_BASE_URL",
            "AWS_BEARER_TOKEN_BEDROCK",
            "OTEL_EXPORTER_OTLP_HEADERS",
        ] {
            assert!(!is_credential(name), "{name}");
        }
    }

    #[test]
    fn a_password_in_a_url_is_found_whatever_the_name() {
        for value in [
            "postgres://app:s3cret@db.example.com:5432/app",
            "http://me:pw@proxy.example.com:8080",
            "--index-url https://user:tok@pypi.example.com/simple",
        ] {
            assert!(has_url_password(value), "{value}");
        }
        for value in [
            "https://example.com/a:b@c",
            "https://user@example.com/",
            "https://user:@example.com/",
            "/usr/bin:/bin",
            "plain",
        ] {
            assert!(!has_url_password(value), "{value}");
        }
    }

    fn env(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs.iter().map(|(k, v)| (OsString::from(k), OsString::from(v))).collect()
    }

    #[test]
    fn scrub_removes_secrets_keeps_the_rest_and_preserves_order_and_values() {
        let out = scrub(env(&[
            ("PATH", "/usr/bin"),
            ("GITHUB_TOKEN", "ghp_decoy"),
            ("AWS_PROFILE", "dev"),
            ("AWS_SECRET_ACCESS_KEY", "decoy"),
            ("DATABASE_URL", "postgres://app:decoy@db/app"),
            ("HOME", "/Users/e2"),
        ]), &[]);
        assert_eq!(out.kept, env(&[("PATH", "/usr/bin"), ("AWS_PROFILE", "dev"), ("HOME", "/Users/e2")]));
        assert_eq!(out.removed, ["AWS_SECRET_ACCESS_KEY", "DATABASE_URL", "GITHUB_TOKEN"]);
    }

    #[test]
    fn a_name_kept_on_request_stays_and_no_other_does() {
        let all = [("MY_TOKEN", "decoy"), ("DB_URL", "postgres://a:decoy@db/x"), ("my_token", "decoy"), ("MY_TOKEN_2", "decoy"), ("X_PASS", "decoy")];
        let out = scrub(env(&all), &["MY_TOKEN".into(), "DB_URL".into(), "UNSET".into()]);
        assert_eq!(out.kept, env(&[("MY_TOKEN", "decoy"), ("DB_URL", "postgres://a:decoy@db/x"), ("MY_TOKEN_2", "decoy")]));
        assert_eq!(out.removed, ["X_PASS", "my_token"]);
    }

    #[test]
    fn a_name_or_value_that_is_not_utf8_is_judged_not_refused() {
        let bad = OsString::from_vec(vec![b'X', 0xff]);
        let token = OsString::from_vec(b"MY_TOKEN".to_vec());
        let out = scrub([(bad.clone(), bad.clone()), (token, bad.clone())], &[]);
        assert_eq!(out.kept, vec![(bad.clone(), bad)]);
        assert_eq!(out.removed, ["MY_TOKEN"]);
    }

    #[test]
    fn an_environment_with_no_secrets_is_left_whole() {
        let out = scrub(env(&[("PATH", "/usr/bin"), ("HOME", "/Users/e2")]), &[]);
        assert_eq!(out.kept.len(), 2);
        assert!(out.removed.is_empty());
    }
}
