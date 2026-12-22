//! Crash-test driver for password rotation against a real PostgreSQL.
//! Usage: rotate_once <dir> <socket_dir> <port> <new_password> [pause_after_alter_secs]
//! `dir` holds `password` (the tenant's password file) and `state` (the step record).
//! The admin role and its password come from env PGADMIN_PASSWORD (test harness only).
//! With a pause, the process sleeps after ALTER ROLE returns and before the step is
//! recorded, so the harness can kill -9 it in that window.
use agent_pgdb::rotate::{rotate, RoleAdmin, RotationPaths};
use agent_pgdb::PgError;
use async_trait::async_trait;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct PsqlAdmin {
    socket_dir: String,
    port: String,
    pause_secs: u64,
}

fn run_sql(a: &PsqlAdmin, sql: &str) -> Result<String, PgError> {
    let mut child = Command::new("psql")
        .args([
            "-h",
            &a.socket_dir,
            "-p",
            &a.port,
            "-U",
            "admin",
            "-d",
            "postgres",
            "-tAq",
            "-v",
            "ON_ERROR_STOP=1",
        ])
        .env(
            "PGPASSWORD",
            std::env::var("PGADMIN_PASSWORD").unwrap_or_default(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| PgError::Refused(e.to_string()))?;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(sql.as_bytes())
        .map_err(|e| PgError::Refused(e.to_string()))?;
    let out = child
        .wait_with_output()
        .map_err(|e| PgError::Refused(e.to_string()))?;
    if !out.status.success() {
        return Err(PgError::Refused(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[async_trait]
impl RoleAdmin for PsqlAdmin {
    async fn alter_password(&self, user: &str, password: &str) -> Result<(), PgError> {
        // Password is a plain hex string from the harness: no quoting hazard.
        run_sql(self, &format!("ALTER ROLE {user} PASSWORD '{password}';\n"))?;
        if self.pause_secs > 0 {
            std::thread::sleep(std::time::Duration::from_secs(self.pause_secs));
        }
        Ok(())
    }
    async fn end_sessions(&self, user: &str) -> Result<(), PgError> {
        run_sql(self, &format!("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{user}' AND pid <> pg_backend_pid();\n"))?;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), PgError> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: rotate_once <dir> <socket_dir> <port> <new_password> [pause_secs]");
        std::process::exit(2);
    }
    let dir = PathBuf::from(&args[1]);
    let paths = RotationPaths {
        password_file: dir.join("password"),
        state_file: dir.join("state"),
    };
    let admin = PsqlAdmin {
        socket_dir: args[2].clone(),
        port: args[3].clone(),
        pause_secs: args.get(5).and_then(|s| s.parse().ok()).unwrap_or(0),
    };
    rotate(&admin, &paths, "tenant", &args[4]).await
}
