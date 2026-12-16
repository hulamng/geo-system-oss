"""Read-only bridge to the official larksuite/cli (validated with 1.0.98).

Credentials belong to the CLI's own credential store. This module accepts no
app secret, access token, arbitrary command or shell script. A successful read
is a source snapshot, never approval to publish the material.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
from urllib.parse import parse_qs, urlsplit, urlunsplit


class AdapterError(RuntimeError):
    """A sanitized error suitable for the local workbench UI."""

    def __init__(self, message: str, code: str = "feishu_error"):
        super().__init__(message)
        self.code = code


_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{4,255}\Z")
_TABLE = re.compile(r"tbl[A-Za-z0-9_-]{1,252}\Z")
_VIEW = re.compile(r"vew[A-Za-z0-9_-]{1,252}\Z")
_DOMAINS = ("feishu.cn", "larksuite.com", "larkoffice.com")


def _canonical(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _integer(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _reject_nonfinite(value):
    raise ValueError("non-finite JSON number")


def _finite_float(value):
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("non-finite JSON number")
    return parsed


class FeishuAdapter:
    """Use the locally authorized user identity; no implicit OAuth or writes.

    ``binary`` is a single executable path/name, not a command string. If it is
    absent, use GEO_FEISHU_BIN and then lark-cli on PATH. A read uses at most 50
    pages / 10,000 records and fails atomically when a snapshot is incomplete.
    """

    PAGE_SIZE = 200
    MAX_PAGES = 50
    MAX_OUTPUT_BYTES = 8 * 1024 * 1024
    MAX_CONTENT_BYTES = 5 * 1024 * 1024

    def __init__(self, binary=None, timeout=30):
        candidate = binary or os.environ.get("GEO_FEISHU_BIN") or "lark-cli"
        if not isinstance(candidate, str) or not candidate.strip() or any(ord(c) < 32 for c in candidate):
            raise AdapterError("飞书 CLI 路径无效，请填写一个可执行文件路径。", "invalid_config")
        self.binary = candidate.strip()
        if isinstance(timeout, bool) or not isinstance(timeout, (float, int)) or not math.isfinite(timeout) or timeout <= 0:
            raise AdapterError("飞书 CLI 超时必须是正数。", "invalid_config")
        self.timeout = min(float(timeout), 120.0)

    def _executable(self):
        path = shutil.which(self.binary)
        if not path:
            raise AdapterError("未找到官方 lark-cli。请安装 CLI，并将其加入 PATH，或设置 GEO_FEISHU_BIN。", "not_installed")
        # Windows can implicitly invoke a shell for .cmd/.bat even with
        # shell=False. Require the official native executable on Windows.
        if os.name == "nt" and path.lower().endswith((".cmd", ".bat")):
            raise AdapterError("请将 GEO_FEISHU_BIN 指向官方 lark-cli.exe，不能使用 .cmd/.bat 包装脚本。", "invalid_config")
        return path

    @staticmethod
    def _failure(stdout, stderr, returncode):
        # Inspect locally, but never expose raw CLI diagnostics: they can
        # contain document text, paths, app IDs or credential metadata.
        message = (stdout + "\n" + stderr).lower()
        if re.search(r"not configured|config(?:uration)?.{0,35}(?:missing|not found)|config init|missing.{0,20}app|未配置", message):
            return AdapterError("飞书应用尚未配置。请在本机终端运行 lark-cli config init，再完成只读授权。", "unconfigured")
        if re.search(r"unauthenticated|not logged|login required|auth login|token.{0,25}(?:expired|invalid)|未登录|登录已过期", message):
            return AdapterError("飞书用户身份未登录或已失效，请在本机终端完成 lark-cli auth login 的只读授权。", "login_required")
        if re.search(r"forbidden|permission|scope|access denied|权限|403", message):
            return AdapterError("没有读取该飞书资料的权限，请检查应用只读权限和该用户对资料的访问权限。", "permission_denied")
        if re.search(r"rate.limit|too many|429|频率", message):
            return AdapterError("飞书限制了请求频率，请稍后重试；本次未保存不完整资料。", "rate_limited")
        if re.search(r"not found|not exist|404|不存在", message):
            return AdapterError("飞书资料不存在或当前用户不可访问，请核对链接和分享权限。", "source_unavailable")
        if re.search(r"unknown flag|unknown command|unsupported|未识别", message):
            return AdapterError("当前 CLI 不支持所需只读命令，请检查官方 lark-cli 版本和接入说明。", "unsupported_cli")
        return AdapterError("飞书 CLI 读取失败。请在本机检查 CLI 状态、网络和权限；本次未同步资料。", "cli_failed")

    def _run(self, operation, arguments=()):
        # Command names come only from this fixed allowlist. Callers cannot
        # supply verbs or shell fragments through source records.
        commands = {
            "version": ("--version",),
            "status": ("auth", "status", "--json"),
            "document": ("docs", "+fetch"),
            "bitable": ("base", "+record-list"),
        }
        if operation not in commands:
            raise AdapterError("只读适配器不支持该操作。", "operation_not_allowed")
        argv = [self._executable(), *commands[operation], *arguments]
        try:
            result = subprocess.run(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, shell=False, timeout=self.timeout,
                encoding="utf-8", errors="replace", check=False,
            )
        except subprocess.TimeoutExpired:
            raise AdapterError("飞书读取超时，请稍后重试；本次未保存不完整资料。", "timeout") from None
        except OSError:
            raise AdapterError("无法运行飞书 CLI，请检查可执行文件路径和本机权限。", "cli_unavailable") from None
        if len(result.stdout.encode("utf-8")) + len(result.stderr.encode("utf-8")) > self.MAX_OUTPUT_BYTES:
            raise AdapterError("飞书单次返回过大，请缩小资料范围或使用 CSV 导入。", "output_too_large")
        if result.returncode != 0:
            raise self._failure(result.stdout, result.stderr, result.returncode)
        if operation == "version":
            match = re.search(r"\blark-cli\s+(?:version\s+)?v?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)", result.stdout)
            if not match:
                raise AdapterError("无法确认该程序是官方 lark-cli，请检查可执行文件路径。", "unsupported_cli")
            return match.group(1)
        try:
            value = json.loads(result.stdout, parse_constant=_reject_nonfinite, parse_float=_finite_float)
        except (ValueError, RecursionError):
            raise AdapterError("飞书 CLI 返回了无法识别的数据，请检查版本；本次未同步资料。", "invalid_response") from None
        if not isinstance(value, dict):
            raise AdapterError("飞书 CLI 返回格式不正确；本次未同步资料。", "invalid_response")
        if value.get("ok") is False or ("code" in value and value["code"] not in (0, "0")) or value.get("error"):
            raise self._failure(result.stdout, result.stderr, 1)
        return value

    def status(self) -> dict:
        """Local credential readiness, without claiming remote permission."""
        result = {"status": "not_installed", "message": "未连接飞书。", "version": "",
                  "installed": False, "configured": False, "authenticated": False,
                  "network_verified": False, "read_only": True, "identity": "user"}
        try:
            result["version"] = self._run("version")
            result["installed"] = True
            raw = self._run("status")
            identities = raw.get("identities")
            if not isinstance(identities, dict) or not isinstance(identities.get("user"), dict):
                raise AdapterError("CLI 身份状态格式不兼容，请检查官方 CLI 版本。", "invalid_response")
            user = identities["user"]
            result["configured"] = bool(raw.get("appId"))
            if user.get("available") is True and user.get("verified") is not False:
                result.update(status="ready", configured=True, authenticated=True,
                              message="CLI 用户凭据已就绪；尚未验证具体资料权限，成功同步后才表示资料已接通。")
            elif result["configured"]:
                result.update(status="login_required", message="应用已配置，当前用户尚未授权或凭据已失效；请在本机完成只读登录。")
            else:
                result.update(status="unconfigured", message="飞书应用尚未配置，请先在本机终端完成 lark-cli config init。")
        except AdapterError as error:
            result.update(status=error.code, message=str(error))
        return result

    @staticmethod
    def _source(value, kind):
        if not isinstance(value, str) or not value.strip() or len(value) > 2048 or any(ord(c) < 32 for c in value):
            raise AdapterError("请输入有效的飞书资料链接或 ID。", "invalid_source")
        value = value.strip()
        if _TOKEN.fullmatch(value):
            return value, "", {}
        try:
            parsed = urlsplit(value)
            hostname = (parsed.hostname or "").lower()
            if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.port
                    or not any(hostname == domain or hostname.endswith("." + domain) for domain in _DOMAINS)):
                raise ValueError("invalid URL")
            parts = parsed.path.strip("/").split("/")
            valid_kinds = ("docx", "wiki") if kind == "document" else ("base",)
            if len(parts) != 2 or parts[0] not in valid_kinds or not _TOKEN.fullmatch(parts[1]):
                raise ValueError("invalid path")
            query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=20)
            # Never forward arbitrary query parameters or fragments to the CLI.
            clean = urlunsplit(("https", hostname, parsed.path, "", ""))
            return parts[1], clean, query
        except ValueError:
            message = ("请输入 https 的飞书/Lark docx 或 wiki 文档链接。" if kind == "document"
                       else "请输入飞书/Lark 的 /base/ 多维表格链接；知识库里的表格请先获取原始多维表格链接。")
            raise AdapterError(message, "invalid_source") from None

    @staticmethod
    def _payload(raw, required):
        # Typed docs shortcuts use an ok/data envelope. Base's legacy shortcut
        # may return its data object directly; accept only a recognizable shape.
        if required in raw:
            return raw
        data = raw.get("data")
        if isinstance(data, dict) and required in data:
            return data
        raise AdapterError("飞书资料返回结构不兼容；本次未同步资料。", "invalid_response")

    def read_document(self, url_or_id) -> dict:
        token, clean_url, _ = self._source(url_or_id, "document")
        raw = self._run("document", ("--doc", clean_url or token, "--doc-format", "markdown", "--as", "user"))
        data = self._payload(raw, "document")
        document = data["document"]
        if not isinstance(document, dict) or not isinstance(document.get("content"), str):
            raise AdapterError("文档未返回可读取的正文；本次未同步资料。", "invalid_response")
        content = document["content"]
        if len(content.encode("utf-8")) > self.MAX_CONTENT_BYTES:
            raise AdapterError("文档过大，请拆分资料或通过 CSV 导入已整理的事实。", "output_too_large")
        remote_id = document.get("document_id")
        if not isinstance(remote_id, str) or not _TOKEN.fullmatch(remote_id):
            raise AdapterError("文档没有有效的来源 ID；本次未同步资料。", "invalid_response")
        revision = document.get("revision_id")
        if not _integer(revision):
            raise AdapterError("文档没有有效版本号；本次未同步资料。", "invalid_response")
        title = document.get("title")
        if not isinstance(title, str) or not title.strip():
            heading = re.search(r"(?m)^#{1,6}\s+(.+?)\s*#*\s*$", content)
            title = heading.group(1) if heading else "飞书文档"
        return {"title": title[:200], "content": content, "source_id": remote_id,
                "revision": str(revision), "url": clean_url, "content_hash": _hash(content),
                "complete": True}

    @staticmethod
    def _matrix(data):
        fields, ids, types = (data.get(key) for key in ("fields", "field_id_list", "field_type_list"))
        lists = (fields, ids, types, data.get("record_id_list"))
        if any(not isinstance(items, list) or any(not isinstance(item, str) or not item for item in items) for items in lists):
            raise AdapterError("多维表格字段结构不正确；本次未同步资料。", "invalid_response")
        if len(fields) != len(ids) or len(ids) != len(types) or len(set(ids)) != len(ids):
            raise AdapterError("多维表格字段数量不一致或 ID 重复；本次未同步资料。", "invalid_response")
        row_ids, rows = data["record_id_list"], data.get("data")
        if not isinstance(rows, list) or len(rows) != len(row_ids):
            raise AdapterError("多维表格行数据不完整；本次未同步资料。", "invalid_response")
        if any(not isinstance(row, list) or len(row) != len(fields) for row in rows):
            raise AdapterError("多维表格某行缺少字段；本次未同步资料。", "invalid_response")
        if not isinstance(data.get("has_more"), bool):
            raise AdapterError("多维表格缺少分页完成标记；本次未同步资料。", "incomplete_snapshot")
        if not isinstance(data.get("timezone"), str) or not data["timezone"]:
            raise AdapterError("多维表格缺少时区信息；本次未同步资料。", "invalid_response")
        if data.get("rev") is not None and not _integer(data["rev"]):
            raise AdapterError("多维表格版本号无效；本次未同步资料。", "invalid_response")
        if data.get("query_context") is not None and not isinstance(data["query_context"], dict):
            raise AdapterError("多维表格查询范围格式不正确；本次未同步资料。", "invalid_response")
        if data.get("ignored_fields") or data.get("record_not_found"):
            raise AdapterError("飞书返回了忽略字段或缺失记录，不能将其视为完整资料；请调整权限或改用 CSV。", "incomplete_snapshot")
        schema = [{"id": field_id, "name": name, "type": field_type}
                  for field_id, name, field_type in zip(ids, fields, types)]
        # Stable field IDs avoid collisions when users rename fields or use
        # the field name record_id. Preserve values, including null, verbatim.
        records = [{"record_id": record_id, "fields": dict(zip(ids, row))}
                   for record_id, row in zip(row_ids, rows)]
        return schema, records

    def read_bitable(self, url_or_token, table_id=None) -> dict:
        token, clean_url, query = self._source(url_or_token, "bitable")
        query_tables = query.get("table", [])
        if len(query_tables) > 1 or (table_id and query_tables and table_id != query_tables[0]):
            raise AdapterError("链接中的数据表 ID 与指定 ID 冲突，请只选择一个明确的数据表。", "invalid_source")
        table_id = table_id or (query_tables[0] if query_tables else None)
        if not isinstance(table_id, str) or not _TABLE.fullmatch(table_id):
            raise AdapterError("请提供以 tbl 开头的数据表 ID，或复制含 table 参数的多维表格链接。", "invalid_source")
        views = query.get("view", [])
        if len(views) > 1 or (views and not _VIEW.fullmatch(views[0])):
            raise AdapterError("多维表格视图 ID 无效。", "invalid_source")
        view_id = views[0] if views else None
        all_records, seen = [], set()
        fingerprint = None
        first = None
        offset = 0
        total_bytes = 0
        for page_index in range(self.MAX_PAGES):
            args = ["--base-token", token, "--table-id", table_id, "--format", "json",
                    "--limit", str(self.PAGE_SIZE), "--offset", str(offset), "--as", "user"]
            if view_id:
                args.extend(("--view-id", view_id))
            data = self._payload(self._run("bitable", args), "fields")
            schema, records = self._matrix(data)
            if len(records) > self.PAGE_SIZE:
                raise AdapterError("飞书返回行数超过分页限制；本次未同步资料。", "invalid_response")
            current = _canonical({"schema": schema, "rev": data.get("rev"),
                                  "timezone": data["timezone"], "query": data.get("query_context")})
            if first is None:
                first, fingerprint = data, current
            elif fingerprint != current:
                raise AdapterError("读取过程中表格版本、字段或查询范围发生变化，请重试；本次没有覆盖旧资料。", "snapshot_changed")
            if data["has_more"] and data.get("rev") is None:
                raise AdapterError("多页表格缺少版本号，无法确认同一快照；请改用较小视图或 CSV。", "incomplete_snapshot")
            for record in records:
                if record["record_id"] in seen:
                    raise AdapterError("分页出现重复记录，表格可能正在变化；请重试。", "snapshot_changed")
                seen.add(record["record_id"])
            total_bytes += len(_canonical(records).encode("utf-8"))
            if total_bytes > self.MAX_CONTENT_BYTES:
                raise AdapterError("表格过大，请缩小视图范围或使用 CSV 导入。", "output_too_large")
            all_records.extend(records)
            if not data["has_more"]:
                break
            if not records:
                raise AdapterError("分页没有取得进展；本次未同步不完整资料。", "incomplete_snapshot")
            # This is exactly how official recordexport.BuildManifest computes
            # next_offset. A short page does not mean completion.
            next_offset = offset + len(records)
            if "next_offset" in data and data["next_offset"] != next_offset:
                raise AdapterError("分页偏移不一致；本次未同步资料。", "incomplete_snapshot")
            offset = next_offset
        else:
            raise AdapterError("表格超过 10,000 行的单次同步上限，请缩小视图范围或使用 CSV。", "incomplete_snapshot")
        all_records.sort(key=lambda row: row["record_id"])
        canonical = _canonical({"schema": schema, "timezone": first["timezone"], "records": all_records})
        if len(canonical.encode("utf-8")) > self.MAX_CONTENT_BYTES:
            raise AdapterError("表格内容超过同步上限，请缩小视图范围。", "output_too_large")
        digest = _hash(canonical)
        # Hash is always available; revision is remote rev when supplied.
        # The backend compares content too, so rev-only metadata changes and
        # source content changes can be distinguished without false approval.
        revision = str(first["rev"]) if first.get("rev") is not None else "sha256:" + digest
        if clean_url:
            clean_url += "?table=" + table_id + ("&view=" + view_id if view_id else "")
        return {"title": "飞书多维表格", "content": canonical, "source_id": token + ":" + table_id,
                "revision": revision, "url": clean_url, "records": all_records, "schema": schema,
                "content_hash": digest, "complete": True, "scope": "view" if view_id else "table",
                "record_count": len(all_records), "pages": page_index + 1}
