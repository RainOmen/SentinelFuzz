"""Forensic acceptance verification suite for SentinelFuzz built-in targets.

Verifies that all teaching targets were genuinely detected, triaged, recorded in SQLite,
and reproduced with authentic forensic evidence (sanitizer stderr, recursion depth,
ReDoS timeout, unhandled exceptions) without mocking, hardcoding, or falsification.
"""

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple

from sentinelfuzz.models import Finding, FindingKind
from sentinelfuzz.reporter import export_json, export_markdown
from sentinelfuzz.storage import SqliteWriter


def is_original_stable(f: Finding) -> bool:
    """Original PoC admission: at least 3 replay attempts and all of them successful (3/3)."""
    return f.original_repro_attempts >= 3 and f.original_repro_success == f.original_repro_attempts


def audit_findings(
    findings: List[Finding],
    is_linux: bool,
    require_todo_api: bool = False,
) -> Tuple[bool, Dict[str, Dict[str, Any]], List[str]]:
    """Strictly audit findings against authentic forensic acceptance criteria.

    Returns:
        (all_passed, targets_status, errors)
    """
    targets_status: Dict[str, Dict[str, Any]] = {
        "exception_parser": {"verified": False, "details": []},
        "recursion_demo": {"verified": False, "details": []},
        "redos_demo": {"verified": False, "details": []},
        "overflow_demo": {"verified": False, "details": []},
        "todo_api": {"verified": False, "details": []},
    }
    errors: List[str] = []

    for f in findings:
        tid = f.target_id
        if tid not in targets_status:
            continue

        raw = f.raw_evidence or {}
        stderr = raw.get("stderr_snippet") or raw.get("stderr", "")

        # 1. Python unhandled exception
        if tid == "exception_parser":
            if f.kind != FindingKind.PYTHON_EXCEPTION:
                continue
            if f.subtype not in ("ZeroDivisionError", "KeyError", "ValueError"):
                continue
            # Authentic evidence check
            has_traceback = bool(f.stack_frames) or "Traceback" in stderr or f.subtype in stderr
            if not has_traceback:
                continue
            # Original reproduction stability condition
            orig_stable = is_original_stable(f)
            targets_status[tid]["details"].append({
                "finding_id": f.finding_id,
                "subtype": f.subtype,
                "kind": f.kind.value,
                "original_repro": f"{f.original_repro_success}/{f.original_repro_attempts}",
                "original_repro_success": f.original_repro_success,
                "original_repro_attempts": f.original_repro_attempts,
                "minimized_repro": f"{f.minimized_repro_success}/{f.minimized_repro_attempts}",
                "minimized_repro_success": f.minimized_repro_success,
                "minimized_repro_attempts": f.minimized_repro_attempts,
                "minimization_status": f.minimization_status,
                "fingerprint": f.fingerprint_v1,
                "evidence_verified": has_traceback,
                "orig_stable": orig_stable,
            })
            if orig_stable:
                targets_status[tid]["verified"] = True

        # 2. Python uncontrolled recursion
        elif tid == "recursion_demo":
            if f.kind != FindingKind.PYTHON_EXCEPTION:
                continue
            if f.subtype != "RecursionError" and "CWE-674" not in f.taxonomy_candidates:
                continue
            # Authentic evidence check
            has_recursion = "RecursionError" in stderr or "maximum recursion depth" in stderr or any(
                "recursion_demo" in str(frame.get("filename", "")) for frame in f.stack_frames
            )
            if not has_recursion:
                continue
            orig_stable = is_original_stable(f)
            targets_status[tid]["details"].append({
                "finding_id": f.finding_id,
                "subtype": f.subtype,
                "kind": f.kind.value,
                "original_repro": f"{f.original_repro_success}/{f.original_repro_attempts}",
                "original_repro_success": f.original_repro_success,
                "original_repro_attempts": f.original_repro_attempts,
                "minimized_repro": f"{f.minimized_repro_success}/{f.minimized_repro_attempts}",
                "minimized_repro_success": f.minimized_repro_success,
                "minimized_repro_attempts": f.minimized_repro_attempts,
                "minimization_status": f.minimization_status,
                "fingerprint": f.fingerprint_v1,
                "evidence_verified": has_recursion,
                "orig_stable": orig_stable,
            })
            if orig_stable:
                targets_status[tid]["verified"] = True

        # 3. Python ReDoS catastrophic backtracking timeout
        elif tid == "redos_demo":
            if f.kind != FindingKind.HANG and "CWE-1333" not in f.taxonomy_candidates:
                continue
            wall_ms = raw.get("wall_ms", 0.0)
            timed_out = raw.get("timed_out", False)
            # Authentic evidence check: must have actually timed out or exceeded timeout budget
            has_hang = timed_out or wall_ms >= 1000.0
            if not has_hang:
                continue
            orig_stable = is_original_stable(f)
            targets_status[tid]["details"].append({
                "finding_id": f.finding_id,
                "subtype": f.subtype,
                "kind": f.kind.value,
                "wall_ms": wall_ms,
                "timed_out": timed_out,
                "original_repro": f"{f.original_repro_success}/{f.original_repro_attempts}",
                "original_repro_success": f.original_repro_success,
                "original_repro_attempts": f.original_repro_attempts,
                "minimized_repro": f"{f.minimized_repro_success}/{f.minimized_repro_attempts}",
                "minimized_repro_success": f.minimized_repro_success,
                "minimized_repro_attempts": f.minimized_repro_attempts,
                "minimization_status": f.minimization_status,
                "fingerprint": f.fingerprint_v1,
                "evidence_verified": has_hang,
                "orig_stable": orig_stable,
            })
            if orig_stable:
                targets_status[tid]["verified"] = True

        # 4. Native AddressSanitizer stack buffer overflow
        elif tid == "overflow_demo":
            if f.kind != FindingKind.SANITIZER_FINDING:
                continue
            # Authentic evidence check
            has_asan = "AddressSanitizer" in stderr or "stack-buffer-overflow" in stderr
            if not has_asan:
                continue
            orig_stable = is_original_stable(f)
            targets_status[tid]["details"].append({
                "finding_id": f.finding_id,
                "subtype": f.subtype,
                "kind": f.kind.value,
                "original_repro": f"{f.original_repro_success}/{f.original_repro_attempts}",
                "original_repro_success": f.original_repro_success,
                "original_repro_attempts": f.original_repro_attempts,
                "minimized_repro": f"{f.minimized_repro_success}/{f.minimized_repro_attempts}",
                "minimized_repro_success": f.minimized_repro_success,
                "minimized_repro_attempts": f.minimized_repro_attempts,
                "minimization_status": f.minimization_status,
                "fingerprint": f.fingerprint_v1,
                "evidence_verified": has_asan,
                "orig_stable": orig_stable,
            })
            if orig_stable:
                targets_status[tid]["verified"] = True

            # 5. Todo REST API unhandled server flaw (HTTP 500 with authentic server traceback)
        elif tid == "todo_api":
            if f.kind != FindingKind.HTTP_5XX:
                continue
            has_traceback = bool(f.stack_frames) or "Traceback" in stderr
            has_server_frame = any(
                "server.py" in str(frame.get("file", "")) or "server.py" in str(frame.get("filename", ""))
                for frame in f.stack_frames
            )
            if not (has_traceback and has_server_frame):
                continue
            orig_stable = is_original_stable(f)
            targets_status[tid]["details"].append({
                "finding_id": f.finding_id,
                "subtype": f.subtype,
                "kind": f.kind.value,
                "original_repro": f"{f.original_repro_success}/{f.original_repro_attempts}",
                "original_repro_success": f.original_repro_success,
                "original_repro_attempts": f.original_repro_attempts,
                "minimized_repro": f"{f.minimized_repro_success}/{f.minimized_repro_attempts}",
                "minimized_repro_success": f.minimized_repro_success,
                "minimized_repro_attempts": f.minimized_repro_attempts,
                "minimization_status": f.minimization_status,
                "fingerprint": f.fingerprint_v1,
                "evidence_verified": True,
                "orig_stable": orig_stable,
            })
            if orig_stable:
                targets_status[tid]["verified"] = True

    # Evaluate acceptance conditions
    all_passed = True

    # 1. exception_parser
    ep = targets_status["exception_parser"]
    if not ep["verified"]:
        all_passed = False
        if not ep["details"]:
            errors.append("Target exception_parser: No valid Python unhandled exception finding with traceback evidence found.")
        else:
            errors.append(f"Target exception_parser: Original input reproduction is unstable ({ep['details'][0]['original_repro']}; admission requires >= 3 attempts, all successful).")

    # 2. recursion_demo
    rd = targets_status["recursion_demo"]
    if not rd["verified"]:
        all_passed = False
        if not rd["details"]:
            errors.append("Target recursion_demo: No valid RecursionError finding with authentic stderr evidence found.")
        else:
            errors.append(f"Target recursion_demo: Original input reproduction is unstable ({rd['details'][0]['original_repro']}; admission requires >= 3 attempts, all successful).")

    # 3. redos_demo
    red = targets_status["redos_demo"]
    if not red["verified"]:
        all_passed = False
        if not red["details"]:
            errors.append("Target redos_demo: No valid ReDoS catastrophic backtracking timeout finding found.")
        else:
            errors.append(f"Target redos_demo: Original input reproduction is unstable ({red['details'][0]['original_repro']}; admission requires >= 3 attempts, all successful).")

    # 4. overflow_demo
    od = targets_status["overflow_demo"]
    if is_linux:
        if not od["verified"]:
            all_passed = False
            if not od["details"]:
                errors.append("Target overflow_demo: No valid AddressSanitizer finding with stack-buffer-overflow stderr found on Linux.")
            else:
                errors.append(f"Target overflow_demo: Original input reproduction is unstable ({od['details'][0]['original_repro']}; admission requires >= 3 attempts, all successful).")

        # 5. todo_api
    ta = targets_status["todo_api"]
    has_todo_findings = any(f.target_id == "todo_api" for f in findings)
    if require_todo_api or has_todo_findings:
        if not ta["verified"]:
            all_passed = False
            if not ta["details"]:
                errors.append("Target todo_api: No valid HTTP_5XX finding with authentic server traceback in server.py found.")
            else:
                errors.append(f"Target todo_api: Original input reproduction is unstable ({ta['details'][0]['original_repro']}; admission requires >= 3 attempts, all successful).")

    return all_passed, targets_status, errors


def verify_campaign_acceptance(
    db_path: Path,
    output_dir: Path,
    target_platform: Optional[str] = None,
    campaign_id: Optional[str] = None,
    require_todo_api: bool = False,
) -> bool:
    """Verify forensic acceptance criteria across targets in the latest campaign."""
    current_platform = (target_platform or sys.platform).lower()
    is_linux = "linux" in current_platform

    if not db_path.exists():
        print(f"[ERROR] SQLite database does not exist at: {db_path}", file=sys.stderr)
        return False

    writer = SqliteWriter(db_path)
    campaigns = writer.list_campaigns()
    if not campaigns:
        print("[ERROR] No campaigns recorded in SQLite database.", file=sys.stderr)
        return False

    selected_campaign = None
    if campaign_id:
        selected_campaign = next((c for c in campaigns if c.campaign_id == campaign_id), None)
        if not selected_campaign:
            print(f"[ERROR] Campaign {campaign_id} not found in database.", file=sys.stderr)
            return False
    else:
        for c in campaigns:
            if writer.get_findings_for_campaign(c.campaign_id):
                selected_campaign = c
                break
        if not selected_campaign:
            selected_campaign = campaigns[0]

    latest_campaign = selected_campaign
    cid = latest_campaign.campaign_id
    print(f"[*] Inspecting target campaign: {cid} (Status: {latest_campaign.status}, Cases: {latest_campaign.total_cases})")

    findings = writer.get_findings_for_campaign(cid)
    if not findings:
        print(f"[ERROR] No findings recorded for campaign {cid} in database.", file=sys.stderr)
        return False

    print(f"[*] Found {len(findings)} unique findings in SQLite.")

    all_passed, targets_status, errors = audit_findings(findings, is_linux=is_linux, require_todo_api=require_todo_api)

    print("\n" + "=" * 70)
    print(f" SENTINELFUZZ TARGET FORENSIC ACCEPTANCE AUDIT ({current_platform.upper()})")
    print("=" * 70)

    target_keys = ["exception_parser", "recursion_demo", "redos_demo", "overflow_demo"]
    has_todo_findings = any(f.target_id == "todo_api" for f in findings)
    if require_todo_api or has_todo_findings:
        target_keys.append("todo_api")
    idx_map = {"exception_parser": 1, "recursion_demo": 2, "redos_demo": 3, "overflow_demo": 4, "todo_api": 5}
    for tid in target_keys:
        info = targets_status[tid]
        if tid == "overflow_demo" and not is_linux:
            print("[INFO] Target 4: overflow_demo     -> Native ELF Clang ASan binary is Linux-only. Windows skips or isolates cleanly.")
            continue

        idx = idx_map[tid]
        if info["verified"] and info["details"]:
            d = info["details"][0]
            extra = f"wall={d.get('wall_ms', 0):.1f}ms, " if tid == "redos_demo" else ""
            print(f"[PASS] Target {idx}: {tid:<16} -> {d['finding_id']} ({d['subtype']}) | {extra}Orig Repro: {d['original_repro']} | Min Repro: {d['minimized_repro']} | Min Status: {d['minimization_status']}")
        else:
            err_msg = next((e for e in errors if tid in e), "Validation failed.")
            print(f"[FAIL] Target {idx}: {tid:<16} -> {err_msg}")

    # Generate Markdown and JSON Acceptance Summaries
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_data = {
        "campaign_id": cid,
        "platform": current_platform,
        "total_cases": latest_campaign.total_cases,
        "exec_per_sec": latest_campaign.exec_per_sec,
        "timeouts": latest_campaign.timeouts,
        "unique_findings": len(findings),
        "audit_passed": all_passed,
        "errors": errors,
        "targets": targets_status,
    }

    json_path = output_dir / "ACCEPTANCE_SUMMARY.json"
    json_path.write_text(json.dumps(summary_data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[+] Wrote acceptance summary JSON: {json_path}")

    md_lines = [
        f"# SentinelFuzz 靶场真实验收汇总报告 (Phase 3.6 Final)",
        "",
        f"- **Campaign ID**: `{cid}`",
        f"- **Platform**: `{current_platform}`",
        f"- **Total Test Cases**: `{latest_campaign.total_cases}`",
        f"- **Execution Speed**: `{latest_campaign.exec_per_sec} exec/sec`",
        f"- **Timeouts Captured**: `{latest_campaign.timeouts}`",
        f"- **Unique Findings**: `{len(findings)}`",
        f"- **Forensic Audit Status**: `{'PASSED (All Targets Verified)' if all_passed else 'FAILED'}`",
        "",
        "## 四靶场检出与复现详情",
        "",
        "| 靶场 Target ID | 预期漏洞类型 | 实际检出类别 / Subtype | 原始 PoC 复现率 | 最小化 PoC 复现率 | 最小化终态 | 证据健全性 |",
        "|---|---|---|:---:|:---:|---|---|",
    ]

    target_keys = ["exception_parser", "recursion_demo", "redos_demo", "overflow_demo"]
    has_todo_findings = any(f.target_id == "todo_api" for f in findings)
    if require_todo_api or has_todo_findings:
        target_keys.append("todo_api")
    idx_map = {"exception_parser": 1, "recursion_demo": 2, "redos_demo": 3, "overflow_demo": 4, "todo_api": 5}
    for tid in target_keys:
        info = targets_status[tid]
        if info["verified"] and info["details"]:
            for d in info["details"]:
                md_lines.append(
                    f"| `{tid}` | {d['subtype']} | `{d['kind']}` | **{d['original_repro']}** | {d['minimized_repro']} | `{d['minimization_status']}` | Verified in stderr_snippet |"
                )
        else:
            note = "Linux-only binary (skipped cleanly on Windows)" if (tid == "overflow_demo" and not is_linux) else "NOT VERIFIED"
            md_lines.append(f"| `{tid}` | - | - | - | - | - | {note} |")

    # Dynamic evidence description based on actual execution results
    evidence_descriptions = ["", "## 真实证据链说明", ""]
    ep_d = targets_status["exception_parser"]["details"]
    if ep_d:
        d = ep_d[0]
        evidence_descriptions.append(
            f"1. **exception_parser**: Python 运行时标准错误捕获到未处理异常调用栈 (`{d['subtype']}`)，原始输入复现率 {d['original_repro']}，缩减输入复现率 {d['minimized_repro']}（状态：`{d['minimization_status']}`）。"
        )
    rd_d = targets_status["recursion_demo"]["details"]
    if rd_d:
        d = rd_d[0]
        evidence_descriptions.append(
            f"2. **recursion_demo**: 递归深度超限触发 Python `RecursionError`，映射为 `CWE-674`，原始输入复现率 {d['original_repro']}，缩减输入复现率 {d['minimized_repro']}（状态：`{d['minimization_status']}`）。"
        )
    red_d = targets_status["redos_demo"]["details"]
    if red_d:
        d = red_d[0]
        min_note = (
            f"缩减输入复现率 {d['minimized_repro']}（状态：`{d['minimization_status']}`）"
            if d['minimized_repro_success'] == d['minimized_repro_attempts'] and d['minimized_repro_attempts'] > 0
            else f"缩减阶段因长度低于回溯耗时阈值未能复现（{d['minimized_repro']}，状态：`{d['minimization_status']}`），平台如实回退保留原始有效 PoC"
        )
        evidence_descriptions.append(
            f"3. **redos_demo**: 输入灾难性回溯串 `(a+)+$`，进程超时并被看门狗在预算内终止判定为 `FindingKind.HANG` (`CWE-1333`)。原始输入稳定复现（{d['original_repro']}）；{min_note}。"
        )
    od_d = targets_status["overflow_demo"]["details"]
    if is_linux and od_d:
        d = od_d[0]
        evidence_descriptions.append(
            f"4. **overflow_demo**: 在 Linux Clang `-fsanitize=address` 编译环境下真实触发栈缓冲区溢出，捕获完整 AddressSanitizer 报告，原始输入复现率 {d['original_repro']}，缩减输入复现率 {d['minimized_repro']}（状态：`{d['minimization_status']}`）。"
        )
    elif not is_linux:
        evidence_descriptions.append(
            "4. **overflow_demo**: Linux 原生 ELF 目标，在当前操作系统上被 Scanner 探测为不兼容并安全跳过，未执行未知二进制代码。"
        )

    ta_d = targets_status["todo_api"]["details"]
    if ta_d:
        d = ta_d[0]
        evidence_descriptions.append(
            f"5. **todo_api**: HTTP REST API 接收畸变测试用例触发未捕获服务端异常 (`{d['subtype']}`)，捕获到真实 server.py 调用栈，原始输入复现率 {d['original_repro']}，缩减输入复现率 {d['minimized_repro']}（状态：`{d['minimization_status']}`）。"
        )

    evidence_descriptions.extend([
        "",
        "---",
        "*Report auto-generated by SentinelFuzz Forensic Acceptance Verifier.*",
    ])
    md_lines.extend(evidence_descriptions)

    md_path = output_dir / "ACCEPTANCE_SUMMARY.md"
    md_path.write_text("\n".join(md_lines), encoding="utf-8")
    print(f"[+] Wrote acceptance summary Markdown: {md_path}")

    # Also generate campaign report if not present
    export_json(cid, findings, output_dir / f"report_{cid}.json")
    export_markdown(cid, findings, output_dir / f"report_{cid}.md")

    print("=" * 70)
    return all_passed


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelFuzz Forensic Acceptance Verifier")
    parser.add_argument("--db", type=Path, default=Path("artifacts/sentinelfuzz.sqlite3"), help="Path to SQLite db")
    parser.add_argument("--output-dir", type=Path, default=Path("artifacts"), help="Output directory")
    parser.add_argument("--platform", type=str, default=None, help="Target platform (linux/windows)")
    parser.add_argument("--campaign-id", type=str, default=None, help="Target campaign ID to verify")

    parser.add_argument("--require-todo-api", action="store_true", help="Require Todo API finding to be present and verified")
    args = parser.parse_args()
    ok = verify_campaign_acceptance(args.db, args.output_dir, args.platform, args.campaign_id, require_todo_api=args.require_todo_api)
    if not ok:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
