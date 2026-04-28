

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::{Command, Stdio};
use std::io::{BufRead, BufReader};
use tauri::{Emitter, Window};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone)]
struct ScanOutput { line: String, done: bool, error: Option<String> }

#[derive(Serialize, Deserialize, Clone)]
struct TermOutput { data: String }

#[tauri::command]
async fn run_scan(
    window: Window,
    target: String,
    modules: String,
    format: String,
    output_dir: String,
    ai_provider: Option<String>,
    ai_key: Option<String>,
) -> Result<String, String> {
    let mut args = vec![
        "scan".to_string(),
        "--target".to_string(), target,
        "--modules".to_string(), modules,
        "--format".to_string(), format,
        "--output".to_string(), output_dir,
    ];
    if let (Some(p), Some(k)) = (ai_provider, ai_key) {
        if !p.is_empty() && !k.is_empty() {
            args.extend(["--ai-provider".to_string(), p, "--ai-key".to_string(), k]);
        }
    }
    stream_command(window, "argus", args, "scan-output").await
}

#[tauri::command]
async fn run_web(window: Window, target: String, output_dir: String, format: String) -> Result<String, String> {
    stream_command(window, "argus", vec![
        "scan".to_string(), "--target".to_string(), target,
        "--modules".to_string(), "web".to_string(),
        "--format".to_string(), format,
        "--output".to_string(), output_dir,
    ], "scan-output").await
}

#[tauri::command]
async fn run_ai_test(window: Window, endpoint: String, format: String, output_dir: String) -> Result<String, String> {
    stream_command(window, "argus", vec![
        "ai-test".to_string(),
        "--endpoint".to_string(), endpoint,
        "--format".to_string(), format,
        "--output".to_string(), output_dir,
    ], "scan-output").await
}

#[tauri::command]
async fn run_terminal_cmd(window: Window, cmd: String) -> Result<String, String> {
    let parts: Vec<String> = cmd.split_whitespace().map(String::from).collect();
    if parts.is_empty() { return Ok("".to_string()); }
    let (prog, args) = (parts[0].clone(), parts[1..].to_vec());
    stream_command(window, &prog, args, "term-output").await
}

#[tauri::command]
fn check_argus() -> bool {
    Command::new("argus").arg("--version").output().is_ok()
}

async fn stream_command(
    window: Window, prog: &str, args: Vec<String>, event: &str,
) -> Result<String, String> {
    let mut child = Command::new(prog)
        .args(&args)
        .env("PYTHONIOENCODING", "utf-8")
        .env("PYTHONUTF8", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to start '{}': {}", prog, e))?;

    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();

    let reader = BufReader::new(stdout);
    for line in reader.lines() {
        let line = line.map_err(|e| e.to_string())?;
        let _ = window.emit(event, ScanOutput { line, done: false, error: None });
    }

    let err_reader = BufReader::new(stderr);
    for line in err_reader.lines() {
        if let Ok(line) = line {
            if !line.trim().is_empty() {
                let _ = window.emit(event, ScanOutput {
                    line: line.clone(), done: false,
                    error: Some(line),
                });
            }
        }
    }

    let status = child.wait().map_err(|e| e.to_string())?;
    let done_line = if status.success() { "✓ Done".to_string() } else { "✗ Failed".to_string() };
    let _ = window.emit(event, ScanOutput { line: done_line.clone(), done: true, error: None });
    Ok(if status.success() { "done".to_string() } else { "failed".to_string() })
}

#[tauri::command]
async fn get_history() -> Result<Vec<serde_json::Value>, String> {
    let output = Command::new("argus")
        .args(["history", "--limit", "50"])
        .env("PYTHONIOENCODING", "utf-8").env("PYTHONUTF8", "1")
        .output().map_err(|e| e.to_string())?;

    Ok(vec![])
}

#[tauri::command]
async fn get_stats() -> Result<serde_json::Value, String> {
    Ok(serde_json::json!({"total_scans":0,"total_targets":0,"total_findings":0,"critical":0,"high":0,"medium":0,"low":0}))
}

#[tauri::command]
async fn delete_scan(id: i64) -> Result<bool, String> {
    Ok(true)
}

#[tauri::command]
async fn get_plugins() -> Result<Vec<serde_json::Value>, String> {
    Ok(vec![])
}

#[tauri::command]
async fn open_link(url: String) -> Result<(), String> {
    open::that(&url).map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_suites() -> Result<Vec<serde_json::Value>, String> {
    Ok(vec![])
}

#[tauri::command]
async fn get_test_cases(suite_id: String) -> Result<Vec<serde_json::Value>, String> {
    Ok(vec![])
}

#[tauri::command]
async fn get_mock_routes() -> Result<Vec<serde_json::Value>, String> {
    Ok(vec![])
}

#[tauri::command]
async fn run_terminal_cmd_capture(cmd: String) -> Result<String, String> {
    let parts: Vec<String> = cmd.split_whitespace().map(String::from).collect();
    if parts.is_empty() { return Ok("".to_string()); }
    let output = Command::new(&parts[0])
        .args(&parts[1..])
        .env("PYTHONIOENCODING", "utf-8")
        .env("PYTHONUTF8", "1")
        .output()
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            run_scan, run_web, run_ai_test,
            run_terminal_cmd, check_argus,
            get_history, get_stats, delete_scan, get_plugins, open_link,
            get_suites, get_test_cases, get_mock_routes, run_terminal_cmd_capture,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
