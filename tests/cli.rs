use std::process::Command;

#[test]
fn bad_arguments_fail_before_sampling() {
    for args in [
        "--samples 0",
        "--interval-ms 49",
        "--interval-ms 60001",
        "--pid -1",
        "--name",
        "--once --samples 3",
        "--typo",
        "--read x --pid 1",
        "--capture 0.0.0.0",
        "--capture 127.0.0.1 --seconds 301",
        "--read x --capture 127.0.0.1",
        "--out dump.pcapng",
        "--etw --once",
        "--etw --name demo.exe",
        "--read - --etw",
        "--port 70000",
        "--tree --timeline --pid 1",
        "--tree --seconds 5",
        "--tree --out bad.jsonl",
        "--timeline",
        "--timeline --pid 0",
        "--timeline --pid 1 --all",
        "--timeline --pid 2 --etw",
        "--all",
        "--detect",
        "--detect --tree",
        "--timeline --detect",
        "--timeline --pid 1 --exceptions policy.json",
        "--exceptions foo",
        "--rules --exceptions foo",
        "--rules --analyze x",
        "--rules --out out.jsonl",
        "--analyze x --pid 1",
        "--analyze x --all",
        "--analyze x --seconds 3",
        "--analyze x --interval-ms 250",
        "--analyze x --read y",
        "--analyze x --analyze y",
        "--analyze x --detect",
        "--analyze x --exceptions a --exceptions b",
        "--analyze x --out",
        "--analyze x --out a --out b",
        "--timeline --detect --pid 23 --pid 1",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_sentineltrace"))
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args}");
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn help_runs_without_network_permissions() {
    let out = Command::new(env!("CARGO_BIN_EXE_sentineltrace"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("--changes-only")
    );
}
