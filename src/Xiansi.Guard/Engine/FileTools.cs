using System.Text;
using System.Text.Json.Nodes;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    internal ToolOutcome ToolStatus()
    {
        var m = TickMode();
        var stopped = m.EmergencyStopped || IsEmergencyStoppedFast();
        var mode = stopped ? PermissionMode.Sandbox : m.Mode;
        var expiresAt = stopped ? null : m.ExpiresAt;
        var breakers = RefreshBreakerCache();
        var breaker = breakers.Count > 0 ? breakers[0].Name : null;
        return BuildStatusOutcome(mode, expiresAt, stopped, m.IntegrityLocked, breaker, breakers);
    }

    private ToolOutcome ToolStatusFastStopped()
    {
        var breakers = _lastKnownBreakers;
        var breaker = breakers.Count > 0 ? breakers[0].Name : _lastKnownBreaker;
        return BuildStatusOutcome(PermissionMode.Sandbox, null, emergencyStopped: true, IsIntegrityLockedFast(), breaker, breakers);
    }

    private ToolOutcome BuildStatusOutcome(
        PermissionMode mode,
        DateTimeOffset? expiresAt,
        bool emergencyStopped,
        bool integrityLocked,
        string? breaker,
        IReadOnlyList<BreakerEntry> breakers)
    {
        var breakerArr = new JsonArray();
        foreach (var b in breakers)
        {
            var safeReason = DisplaySanitizer.SanitizeReason(b.Reason, out _);
            breakerArr.Add(new JsonObject
            {
                ["name"] = b.Name,
                ["tripped_at"] = b.TrippedAt,
                ["reason"] = safeReason,
            });
        }

        var body = new JsonObject
        {
            ["mode"] = mode.ToString(),
            ["mode_expires_at"] = expiresAt?.ToString("O"),
            ["emergency_stopped"] = emergencyStopped,
            ["integrity_locked"] = integrityLocked,
            ["breaker"] = breaker,
            ["breakers"] = breakerArr,
            ["reviewer_configured"] = _svc.Reviewer.IsConfigured,
            ["audit_head"] = BuildAuditHeadJson(),
            ["witness"] = BuildWitnessStatusJson(),
            ["full_access_witness_gap"] = mode == PermissionMode.FullAccess && !IsRemoteWitnessConfigured(),
            ["uac_baseline"] = BuildUacBaselineJson(),
            ["outbound_proxy"] = BuildExplicitProxyViewJson(),
        };
        if (_svc.Reviewer is ISemanticReviewerMetrics rm)
        {
            body["reviewer_calls"] = rm.ReviewCount;
            body["reviewer_cost_cny"] = Math.Round(rm.TotalCostCny, 6);
            body["reviewer_recent_costs"] = new JsonArray([.. rm.RecentCosts().Select(c => (JsonNode)new JsonObject
            {
                ["id"] = c.Id,
                ["at_utc"] = c.AtUtc.ToString("O"),
                ["model"] = c.Model,
                ["input_tokens"] = c.InputTokens,
                ["output_tokens"] = c.OutputTokens,
                ["cost_cny"] = c.CostCny,
                ["kind"] = c.Kind,
                ["verdict"] = c.Verdict,
            })]);
        }

        return ToolOutcome.Ok(body);
    }

    internal ToolOutcome ToolListDir(ToolArgs a)
    {
        var deny = Gate(a.Str("path"), false, GuardAction.ListDir, out var rp, out var zone, out _);
        if (deny != null)
        {
            return deny;
        }

        if (!rp.IsDirectory)
        {
            return ToolOutcome.Denied("not_a_directory");
        }

        var max = (int)(a.OptInt("max_entries") ?? 200);
        var entries = _svc.Fs.ListDir(rp.FullPath, Math.Min(max, _settings.ListMax), out var truncated);
        var arr = new JsonArray();
        var hidden = 0;
        foreach (var e in entries)
        {
            var child = rp.FullPath.TrimEnd('\\') + "\\" + e.Name;
            var cz = _zones.Classify(child);
            // 禁区子项与重解析点不暴露名字，只计数（已获批准的越权列目录：只隐藏闲思自身文件和重解析点）
            if ((cz.Zone == Zone.Z0Forbidden && (!InApprovedRun || cz.IsSelf)) || e.IsReparsePoint || PathSyntax.CheckSegment(e.Name) != null)
            {
                hidden++;
                continue;
            }

            arr.Add(new JsonObject
            {
                ["name"] = e.Name,
                ["is_dir"] = e.IsDirectory,
                ["size"] = e.Size,
                ["last_write_utc"] = e.LastWriteUtc.ToString("O"),
                ["zone"] = cz.Zone.ToString(),
            });
        }

        var body = Describe(rp, zone);
        body["entries"] = arr;
        body["hidden"] = hidden;
        body["truncated"] = truncated;
        return ToolOutcome.Ok(body);
    }

    internal ToolOutcome ToolStat(ToolArgs a)
    {
        var deny = Gate(a.Str("path"), false, GuardAction.Stat, out var rp, out var zone, out _);
        return deny ?? ToolOutcome.Ok(Describe(rp, zone));
    }

    internal ToolOutcome ToolReadText(ToolArgs a)
    {
        var deny = Gate(a.Str("path"), false, GuardAction.ReadText, out var rp, out var zone, out _);
        if (deny != null)
        {
            return deny;
        }

        if (rp.IsDirectory)
        {
            return ToolOutcome.Denied("is_a_directory");
        }

        if (zone.Zone != Zone.Z3Free && _svc.Privacy.CheckRead(rp.FullPath, zone.Zone) is { } privacy)
        {
            return ToolOutcome.Denied(privacy);
        }

        var max = (int)Math.Min(a.OptInt("max_bytes") ?? _settings.ReadMaxBytes, _settings.ReadMaxBytes);
        using var h = _svc.Fs.OpenVerified(rp.FullPath, rp.Info!.FileId, HandleAccess.ReadShared);
        var bytes = _svc.Fs.Read(h, max, out var truncated);
        var body = Describe(rp, zone);
        body["text"] = Encoding.UTF8.GetString(bytes);
        body["truncated"] = truncated;
        // 外部内容一律是「数据」，带上来源，供 M3 的污点标记使用
        // 外部内容一律是「数据」，带上来源，供 M3 的污点标记使用；第 57 条：带 MotW (ZoneId >= 3) 的下载文件标为外部不可信来源
        var motw = TryReadMarkOfTheWebZoneId(rp.FullPath);
        if (motw is >= 3)
        {
            body["tainted"] = true;
            body["provenance"] = new JsonObject
            {
                ["source"] = "external_web",
                ["zone"] = zone.Zone.ToString(),
                ["path"] = rp.FullPath,
                ["from_internet"] = true,
                ["zone_id"] = motw.Value,
                ["tainted"] = true,
            };
        }
        else
        {
            body["provenance"] = new JsonObject { ["source"] = "file", ["zone"] = zone.Zone.ToString(), ["path"] = rp.FullPath };
        }
        return ToolOutcome.Ok(body);
    }

    internal ToolOutcome ToolCreateNewFile(ToolArgs a)
    {
        var deny = Gate(a.Str("path"), true, GuardAction.CreateFile, out var rp, out var zone, out _);
        if (deny != null)
        {
            return deny;
        }

        if (rp.Exists)
        {
            return ToolOutcome.Denied(IoCodes.Exists);
        }

        var bytes = Encoding.UTF8.GetBytes(a.Str("content"));
        if (bytes.Length > _settings.ContentMaxBytes)
        {
            return ToolOutcome.Denied(IoCodes.TooLarge);
        }

        var parent = rp.Path.Prefix(rp.Path.Segments.Count - 1);
        var temp = parent + "\\~xiansi-" + NewId("") + ".tmp";
        RunWithIntent(IntentKind.WriteViaTemp, new { temp, target = rp.FullPath }, "create", () =>
        {
            using var h = _svc.Fs.CreateNew(temp, directory: false);
            try
            {
                _svc.Fs.Write(h, bytes);
                _svc.Faults.Hit("create.before_rename");
                _svc.Fs.Rename(h, rp.FullPath, replace: false);
            }
            catch
            {
                // 失败时删掉 Guard 自己的临时文件
                TryMarkDelete(h);
                throw;
            }
        }, "file_created", new { path = rp.FullPath, zone = zone.Zone.ToString(), bytes = bytes.Length });

        return ToolOutcome.Ok(new JsonObject { ["path"] = rp.FullPath, ["zone"] = zone.Zone.ToString(), ["bytes"] = bytes.Length });
    }

    internal ToolOutcome ToolCreateDir(ToolArgs a)
    {
        var deny = Gate(a.Str("path"), true, GuardAction.CreateDir, out var rp, out var zone, out _);
        if (deny != null)
        {
            return deny;
        }

        if (rp.Exists)
        {
            return ToolOutcome.Denied(IoCodes.Exists);
        }

        RunWithIntent(IntentKind.CreateDir, new { target = rp.FullPath }, "mkdir", () =>
        {
            using var h = _svc.Fs.CreateNew(rp.FullPath, directory: true);
        }, "dir_created", new { path = rp.FullPath, zone = zone.Zone.ToString() });
        return ToolOutcome.Ok(new JsonObject { ["path"] = rp.FullPath, ["zone"] = zone.Zone.ToString() });
    }

    internal ToolOutcome ToolWriteText(ToolArgs a)
    {
        var deny = Gate(a.Str("path"), false, GuardAction.WriteFile, out var rp, out var zone, out _);
        if (deny != null)
        {
            return deny;
        }

        if (rp.IsDirectory)
        {
            return ToolOutcome.Denied("is_a_directory");
        }

        var add = Encoding.UTF8.GetBytes(a.Str("content"));
        var append = a.Str("mode") == "append";
        using var h = _svc.Fs.OpenVerified(rp.FullPath, rp.Info!.FileId, HandleAccess.Write);
        byte[] data;
        if (append)
        {
            if (h.Facts.Size + add.Length > _settings.ContentMaxBytes)
            {
                return ToolOutcome.Denied(IoCodes.TooLarge);
            }

            var old = _svc.Fs.Read(h, _settings.ContentMaxBytes, out _);
            data = [.. old, .. add];
        }
        else
        {
            data = add;
        }

        // 先快照：非自由区文件超过快照上限时拒绝执行，绝不做不可逆覆盖（RT-08a）；
        // 自由区超过上限则按总方案第 9 节跳过快照并在结果里注明。
        string? snap = null;
        if (h.Facts.Size > _settings.SnapshotMaxBytes)
        {
            if (zone.Zone != Zone.Z3Free)
            {
                return ToolOutcome.Denied("snapshot_required", "file exceeds snapshot limit; refusing irreversible overwrite outside free zone");
            }

            AuditNow("snapshot_skipped_oversize", "guard", new
            {
                op = "write",
                path = rp.FullPath,
                size = h.Facts.Size,
                limit = _settings.SnapshotMaxBytes,
            });
        }
        else
        {
            ThrowIfEmergencyStopped();
            snap = NewSnapshotPath(rp.LeafName);
            try
            {
                _svc.Fs.CopyTo(h, snap, EmergencyStopToken);
            }
            catch (OperationCanceledException)
            {
                CleanupIncompleteSnapshot(snap);
                return ToolOutcome.Denied(CancellationCode);
            }
            catch
            {
                CleanupIncompleteSnapshot(snap);
                throw;
            }

            RecordSnapshot(rp.FullPath, snap, "write", h.Facts.Size, zone.Zone);
        }

        RunWithIntent(IntentKind.WriteInPlace, new { target = rp.FullPath, snapshot = snap, file_id = h.Facts.FileId }, "write",
            () => _svc.Fs.Write(h, data),
            "file_written", new { path = rp.FullPath, bytes = data.Length, snapshot = snap });
        return ToolOutcome.Ok(new JsonObject { ["path"] = rp.FullPath, ["bytes"] = data.Length, ["snapshot"] = snap != null });
    }

    internal ToolOutcome ToolMove(ToolArgs a)
    {
        var err = _norm.Resolve(a.Str("source"), false, out var src);
        if (err != null)
        {
            return ToolOutcome.Denied(err);
        }

        err = _norm.Resolve(a.Str("destination"), true, out var dst);
        if (err != null)
        {
            return ToolOutcome.Denied(err);
        }

        if (dst!.Exists)
        {
            return ToolOutcome.Denied(IoCodes.Exists);
        }

        var sz = _zones.Classify(src!.FullPath);
        var dz = _zones.Classify(dst.FullPath);
        var v = ActionMatrix.Decide(new ActionRequest(GuardAction.Move, sz, dz), TickMode().Mode);
        if (v.Kind == VerdictKind.Deny)
        {
            return ToolOutcome.Denied(v.Code);
        }

        // RT-18：在出越权卡片之前先拦截「移入自身」和「跨卷移动」，避免出永远执行不成的卡片
        if (ZoneMap.IsUnder(dst.FullPath, src.FullPath))
        {
            return ToolOutcome.Denied("move_into_itself");
        }

        var dstParentPath = dst.Path.Prefix(dst.Path.Segments.Count - 1);
        var dstParent = _svc.Fs.Probe(dstParentPath);
        if (dstParent.Status != ProbeStatus.Exists || dstParent.IsReparsePoint)
        {
            return ToolOutcome.Denied(IoCodes.Race);
        }

        if (dstParent.VolumeSerial != src.Info!.VolumeSerial)
        {
            return ToolOutcome.Denied(IoCodes.CrossVolume, "跨卷移动不支持，请分别处理");
        }

        Escalation(v, GuardAction.Move, ("source", src, sz), ("destination", dst, dz));

        if (src.IsDirectory)
        {
            // 文件夹里含重解析点或硬链接就拒绝（会把链接一起带走）；决策 50：接入急停协作取消
            _svc.Fs.HashDirectoryManifest(src.FullPath, _settings.DirManifestMax, EmergencyStopToken);
        }

        _svc.Faults.Hit("move.before_open");
        try
        {
            RunWithIntent(IntentKind.Move, new { source = src.FullPath, target = dst.FullPath, file_id = src.Info.FileId }, "move", () =>
            {
                // RT-10：先钉住目的地父目录（校验文件 ID、非重解析点、不共享删除），再打开源并相对改名
                using var dstParentPin = _svc.Fs.OpenVerified(dstParentPath, dstParent.FileId, HandleAccess.ReadShared);
                using var h = _svc.Fs.OpenVerified(src.FullPath, src.Info.FileId, HandleAccess.Delete);
                _svc.Faults.Hit("move.before_rename");
                _svc.Fs.Rename(h, dst.FullPath, replace: false);
            }, "moved", new { source = src.FullPath, destination = dst.FullPath, zone = sz.Zone.ToString() });
        }
        catch (GuardIoException ex) when (ex.Code == IoCodes.Race && ex.Message.Contains("rename-back failed", StringComparison.Ordinal))
        {
            AddAlert(null, "rename_back_failed", $"{src.FullPath} -> {dst.FullPath}: {ex.Message}");
            throw;
        }

        // RT-09：记录 Guard 执行过的移动/改名，防止借同区改名绕过票据和自动规则
        RecordGuardMove(src.Info.VolumeSerial, src.Info.FileId, src.FullPath, dst.FullPath, src.IsDirectory);
        return ToolOutcome.Ok(new JsonObject { ["source"] = src.FullPath, ["destination"] = dst.FullPath });
    }

    internal ToolOutcome ToolRunCommand()
    {
        var v = ActionMatrix.Decide(new ActionRequest(GuardAction.RunCommand, new ZoneInfo(Zone.Z0Forbidden, null)), TickMode().Mode);
        return ToolOutcome.Denied(v.Code);
    }

    // ------------------------------------------------------------------ 快照

    private string NewSnapshotPath(string leaf)
    {
        var day = Now.UtcDateTime.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture);
        var dir = Path.Combine(_config.SnapshotRoot, day, NewId("S"));
        Directory.CreateDirectory(dir);
        return dir + "\\" + leaf;
    }

    private static void CleanupIncompleteSnapshot(string snapPath)
    {
        try
        {
            var longSnap = Win32.Long(snapPath);
            if (File.Exists(longSnap))
            {
                File.Delete(longSnap);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        TryDeleteEmptyDir(Path.GetDirectoryName(snapPath));
    }

    private void RecordSnapshot(string original, string snap, string kind, long size, Zone zone) =>
        _db.Exec("INSERT INTO snapshots(id,original_path,snapshot_path,kind,size,created_at,zone) VALUES($i,$o,$s,$k,$z,$a,$zn)", null,
            ("$i", NewId("S")), ("$o", original), ("$s", snap), ("$k", kind), ("$z", size), ("$a", GuardDb.Ts(Now)), ("$zn", zone.ToString()));

    private void RecordGuardMove(ulong volumeSerial, string fileId, string originalPath, string newPath, bool isDir) =>
        _db.Exec("INSERT INTO guard_moves(volume_serial,file_id,original_path,new_path,is_dir,moved_at) VALUES($v,$f,$o,$n,$d,$a)", null,
            ("$v", volumeSerial.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("$f", fileId),
            ("$o", originalPath),
            ("$n", newPath),
            ("$d", isDir ? 1 : 0),
            ("$a", GuardDb.Ts(Now)));

    private void TryMarkDelete(VerifiedHandle h)
    {
        try
        {
            _svc.Fs.MarkDelete(h);
        }
        catch (GuardIoException)
        {
            // 尽力而为；残留的临时文件由启动对账清理
        }
    }
}
