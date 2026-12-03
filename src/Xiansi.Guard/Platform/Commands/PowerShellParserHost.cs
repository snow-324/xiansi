using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.Platform.Commands;

/// <summary>
/// Windows PowerShell 5.1 常驻语法解析宿主。
/// 只调用 [System.Management.Automation.Language.Parser]::ParseInput，绝不求值、绝不执行。
/// </summary>
public sealed class PowerShellParserHost : IPowerShellSyntaxSource, IDisposable
{
    public const int DefaultTimeoutMs = 3000;
    public const int DefaultMaxOutputBytes = 2 * 1024 * 1024;

    private const string BuiltInParserScript = """
using namespace System.Management.Automation.Language
$ProgressPreference='SilentlyContinue'
$ErrorActionPreference='Stop'
$in=New-Object System.IO.StreamReader([Console]::OpenStandardInput(),[Text.Encoding]::ASCII)
$out=New-Object System.IO.StreamWriter([Console]::OpenStandardOutput(),[Text.Encoding]::ASCII)
$out.AutoFlush=$true
$sq=[char[]]@(0x2018,0x2019,0x201A,0x201B,0x201C,0x201D,0x201E,0x201F)
function HSQ([string]$s){if([string]::IsNullOrEmpty($s)){return $false};return($s.IndexOfAny($sq)-ge 0)}
function AL{return ,(New-Object System.Collections.ArrayList)}
function MkA($k,$n,$v,$r,$ha,$ak,$hs,$nv,$ae){
  return [ordered]@{kind=$k;name=$n;value=$v;rawText=$r;hasAttachedArg=$ha;attachedArgKind=$ak;hasSubExpressions=$hs;hasBacktick=($r.IndexOf([char]96)-ge 0);nestedVariables=$nv;arrayElements=$ae}
}
function E2A($e){
  $r=$e.Extent.Text;$em=AL
  if($e -is [StringConstantExpressionAst]){return MkA 'Literal' $null $e.Value $r $false 'Literal' $false $em $em}
  if($e -is [ConstantExpressionAst]){$vs=if($null -eq $e.Value){''}else{[string]$e.Value};return MkA 'Literal' $null $vs $r $false 'Literal' $false $em $em}
  if($e -is [ExpandableStringExpressionAst]){
    $hs=$false;$vs=AL
    foreach($ne in $e.NestedExpressions){if($ne -is [VariableExpressionAst]){[void]$vs.Add($ne.VariablePath.UserPath)}else{$hs=$true}}
    return MkA 'ExpandableString' $null $e.Value $r $false 'Literal' $hs $vs $em
  }
  if($e -is [VariableExpressionAst]){$k=if($e.Splatted){'Splatting'}else{'Variable'};return MkA $k $null $e.VariablePath.UserPath $r $false 'Literal' $false $em $em}
  if($e -is [ScriptBlockExpressionAst]){return MkA 'ScriptBlock' $null $null $r $false 'Literal' $false $em $em}
  if($e -is [ArrayLiteralAst]){
    $els=AL;$ok=$true
    foreach($el in $e.Elements){
      if($el -is [StringConstantExpressionAst]){[void]$els.Add($el.Value)}
      elseif($el -is [ConstantExpressionAst] -and $null -ne $el.Value){[void]$els.Add([string]$el.Value)}
      else{$ok=$false}
    }
    $k=if($ok){'Array'}else{'Dynamic'}
    return MkA $k $null $null $r $false 'Literal' $false $em $els
  }
  return MkA 'Dynamic' $null $null $r $false 'Literal' $false $em $em
}
function R2L($rs){
  $l=AL
  foreach($r in $rs){
    if($r -is [FileRedirectionAst]){
      $loc=$r.Location
      if($loc -is [StringConstantExpressionAst]){$dyn=$false;$t=$loc.Value}
      elseif($loc -is [VariableExpressionAst] -and $loc.VariablePath.UserPath -eq 'null'){$dyn=$false;$t='$null'}
      else{$dyn=$true;$t=$null}
      [void]$l.Add([ordered]@{isMerging=$false;fromStream=$r.FromStream.ToString();toStream=$null;append=[bool]$r.Append;target=$t;targetIsDynamic=$dyn;rawText=$r.Extent.Text})
    }elseif($r -is [MergingRedirectionAst]){
      [void]$l.Add([ordered]@{isMerging=$true;fromStream=$r.FromStream.ToString();toStream=$r.ToStream.ToString();append=$false;target=$null;targetIsDynamic=$false;rawText=$r.Extent.Text})
    }
  }
  return ,$l
}
while($true){
  $line=$in.ReadLine()
  if($null -eq $line){break}
  if($line.Length -eq 0){continue}
  $req=$line|ConvertFrom-Json
  $rid=[int]$req.id;$txt=[string]$req.text
  $toks=$null;$errs=$null
  $ast=[Parser]::ParseInput($txt,[ref]$toks,[ref]$errs)
  $el=AL;foreach($e in $errs){[void]$el.Add($e.Message)}
  if($el.Count -gt 0){$resp=[ordered]@{id=$rid;ok=$false;errors=$el}}
  else{
    $pipes=AL
    foreach($p in $ast.FindAll({param($n)$n -is [PipelineAst]},$true)){
      $icf=$false;$cur=$p.Parent
      while($null -ne $cur){
        if(($cur -is [IfStatementAst])-or($cur -is [SwitchStatementAst])-or($cur -is [ForStatementAst])-or($cur -is [ForEachStatementAst])-or($cur -is [WhileStatementAst])-or($cur -is [DoWhileStatementAst])-or($cur -is [DoUntilStatementAst])-or($cur -is [TryStatementAst])-or($cur -is [CatchClauseAst])-or($cur -is [TrapStatementAst])-or($cur -is [FunctionDefinitionAst])-or($cur -is [ScriptBlockExpressionAst])){$icf=$true;break}
        $cur=$cur.Parent
      }
      $elems=AL
      foreach($pe in $p.PipelineElements){
        $rl=R2L $pe.Redirections
        if($pe -is [CommandAst]){
          $cn=$pe.GetCommandName();$f0=$pe.CommandElements[0].Extent.Text
          $op=if($pe.InvocationOperator -eq [TokenKind]::Ampersand){'Ampersand'}elseif($pe.InvocationOperator -eq [TokenKind]::Dot){'Dot'}else{'None'}
          $al=AL
          for($i=1;$i -lt $pe.CommandElements.Count;$i++){
            $ce=$pe.CommandElements[$i]
            if($ce -is [CommandParameterAst]){
              $ha=($null -ne $ce.Argument);$ak='Literal';$av=$null
              if($ha){$att=E2A $ce.Argument;$ak=$att.kind;$av=$att.value}
              $em=AL;[void]$al.Add((MkA 'Parameter' $ce.ParameterName $av $ce.Extent.Text $ha $ak $false $em $em))
            }else{[void]$al.Add((E2A $ce))}
          }
          [void]$elems.Add([ordered]@{isCommand=$true;commandName=$cn;rawText=$pe.Extent.Text;isDynamicCommand=($null -eq $cn);commandHasBacktick=($f0.IndexOf([char]96)-ge 0);commandHasSmartQuotes=(HSQ $f0);callOperator=$op;args=$al;redirections=$rl})
        }else{
          [void]$elems.Add([ordered]@{isCommand=$false;commandName=$null;rawText=$pe.Extent.Text;isDynamicCommand=$false;commandHasBacktick=$false;commandHasSmartQuotes=$false;callOperator='None';args=(AL);redirections=$rl})
        }
      }
      [void]$pipes.Add([ordered]@{rawText=$p.Extent.Text;elements=$elems;inControlFlow=$icf})
    }
    $mcs=AL
    foreach($mc in $ast.FindAll({param($n)$n -is [InvokeMemberExpressionAst]},$true)){
      $tn=$null
      if($mc.Static){
        if($mc.Expression -is [TypeExpressionAst]){$tn=$mc.Expression.TypeName.FullName}
        elseif($mc.Expression -is [ConvertExpressionAst]){$tn=$mc.Expression.Type.TypeName.FullName}
      }
      $md=-not($mc.Member -is [StringConstantExpressionAst]);$mn=if(-not $md){$mc.Member.Value}else{$null}
      $ma=AL;if($null -ne $mc.Arguments){foreach($a in $mc.Arguments){[void]$ma.Add((E2A $a))}}
      [void]$mcs.Add([ordered]@{isStatic=[bool]$mc.Static;typeName=$tn;targetText=$mc.Expression.Extent.Text;methodName=$mn;methodIsDynamic=$md;arguments=$ma;rawText=$mc.Extent.Text})
    }
    $mas=AL
    foreach($ma in $ast.FindAll({param($n)($n -is [MemberExpressionAst])-and -not($n -is [InvokeMemberExpressionAst])},$true)){
      $md=-not($ma.Member -is [StringConstantExpressionAst]);$mn=if(-not $md){$ma.Member.Value}else{$null}
      [void]$mas.Add([ordered]@{targetText=$ma.Expression.Extent.Text;memberName=$mn;memberIsDynamic=$md;rawText=$ma.Extent.Text})
    }
    $trs=AL
    foreach($tr in $ast.FindAll({param($n)($n -is [TypeExpressionAst])-or($n -is [TypeConstraintAst])},$true)){
      [void]$trs.Add([ordered]@{fullName=$tr.TypeName.FullName;rawText=$tr.Extent.Text})
    }
    $vrs=AL
    foreach($vr in $ast.FindAll({param($n)$n -is [VariableExpressionAst]},$true)){
      [void]$vrs.Add([ordered]@{name=$vr.VariablePath.UserPath;splatted=[bool]$vr.Splatted;rawText=$vr.Extent.Text})
    }
    $sos=AL
    foreach($bo in $ast.FindAll({param($n)$n -is [BinaryExpressionAst]},$true)){
      $on=$bo.Operator.ToString()
      if($on -in @('Plus','Join','Format','Ireplace','Creplace')){
        [void]$sos.Add([ordered]@{operator=$on;rawText=$bo.Extent.Text;involvesCharOrInt=[bool]($bo.Extent.Text -match '\[(?:System\.)?(?:char|int)(?:\[\])?\]')})
      }
    }
    foreach($uo in $ast.FindAll({param($n)$n -is [UnaryExpressionAst]},$true)){
      if($uo.TokenKind -eq [TokenKind]::Join){
        [void]$sos.Add([ordered]@{operator='UnaryJoin';rawText=$uo.Extent.Text;involvesCharOrInt=[bool]($uo.Extent.Text -match '\[(?:System\.)?(?:char|int)(?:\[\])?\]')})
      }
    }
    $sls=AL
    foreach($sl in $ast.FindAll({param($n)($n -is [StringConstantExpressionAst])-or($n -is [ExpandableStringExpressionAst])},$true)){
      $sct=$sl.StringConstantType.ToString()
      [void]$sls.Add([ordered]@{value=$sl.Value;rawText=$sl.Extent.Text;isExpandable=($sl -is [ExpandableStringExpressionAst]);isHereString=($sct -eq 'SingleQuotedHereString' -or $sct -eq 'DoubleQuotedHereString');hasSmartQuotes=(HSQ $sl.Extent.Text)})
    }
    $ass=AL
    foreach($as in $ast.FindAll({param($n)$n -is [AssignmentStatementAst]},$true)){
      $rl=$null
      if($as.Right -is [CommandExpressionAst] -and $as.Right.Expression -is [StringConstantExpressionAst]){$rl=$as.Right.Expression.Value}
      if($as.Left -is [VariableExpressionAst]){
        [void]$ass.Add([ordered]@{targetVar=$as.Left.VariablePath.UserPath;rightLiteral=$rl;rightText=$as.Right.Extent.Text})
      }elseif($as.Left -is [MemberExpressionAst] -and $as.Left.Member -is [StringConstantExpressionAst]){
        [void]$ass.Add([ordered]@{targetVar=$as.Left.Extent.Text;rightLiteral=$rl;rightText=$as.Right.Extent.Text})
      }
    }
    $resp=[ordered]@{id=$rid;ok=$true;errors=$el;tree=[ordered]@{pipelines=$pipes;memberCalls=$mcs;memberAccesses=$mas;typeRefs=$trs;variables=$vrs;stringOps=$sos;stringLiterals=$sls;assignments=$ass}}
  }
  $json=$resp|ConvertTo-Json -Depth 20 -Compress
  $ascii=[regex]::Replace($json,'[^\x00-\x7F]',{param($m)'\u{0:x4}' -f [int]$m.Value[0]})
  $out.WriteLine($ascii)
}
""";

    private readonly object _gate = new();
    private readonly string _tempDirectory;
    private readonly string _script;
    private readonly TimeSpan _timeout;
    private readonly int _maxOutputBytes;
    private readonly string _executablePath;

    private Process? _process;
    private int _nextId;
    private bool _disposed;

    public PowerShellParserHost(string tempDirectory)
        : this(tempDirectory, null, TimeSpan.FromMilliseconds(DefaultTimeoutMs), DefaultMaxOutputBytes, null)
    {
    }

    internal PowerShellParserHost(
        string tempDirectory,
        string? overrideScript,
        TimeSpan timeout,
        int maxOutputBytes = DefaultMaxOutputBytes,
        string? overrideExecutablePath = null)
    {
        ArgumentNullException.ThrowIfNull(tempDirectory);
        _tempDirectory = tempDirectory;
        _script = overrideScript ?? BuiltInParserScript;
        _timeout = timeout;
        _maxOutputBytes = maxOutputBytes;
        _executablePath = overrideExecutablePath ?? ResolvePowerShell51Path();
    }

    public PsParseOutcome Parse(string script, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        lock (_gate)
        {
            if (_disposed)
            {
                return PsParseOutcome.Fail("ps_parser_unavailable", "PowerShell 解析宿主已释放");
            }

            if (!EnsureProcessStarted(out var startError))
            {
                return PsParseOutcome.Fail("ps_parser_unavailable", startError);
            }

            var reqId = ++_nextId;
            var payload = JsonSerializer.Serialize(new { id = reqId, text = script });

            try
            {
                _process!.StandardInput.WriteLine(payload);
                _process.StandardInput.Flush();
            }
            catch (Exception ex)
            {
                KillProcess();
                return PsParseOutcome.Fail("ps_parser_unavailable", $"向解析宿主写入失败: {ex.GetType().Name}");
            }

            var readResult = ReadLineBoundedWithTimeout(_process.StandardOutput, _maxOutputBytes, _timeout, ct);
            if (readResult.Cancelled)
            {
                KillProcess();
                throw new OperationCanceledException(ct);
            }

            if (readResult.TimedOut)
            {
                KillProcess();
                return PsParseOutcome.Fail("ps_parser_timeout", $"PowerShell 解析超过 {(int)_timeout.TotalMilliseconds} 毫秒超时");
            }

            if (readResult.TooLarge)
            {
                KillProcess();
                return PsParseOutcome.Fail("ps_parser_output_too_large", $"PowerShell 解析响应超过 {_maxOutputBytes} 字节上限");
            }

            if (readResult.Line is null)
            {
                KillProcess();
                return PsParseOutcome.Fail("ps_parser_bad_output", "PowerShell 解析宿主意外退出，未返回响应");
            }

            return ParseResponseJson(readResult.Line, reqId);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            KillProcess();
        }
    }

    internal static string ResolvePowerShell51Path()
    {
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return Path.Combine(winDir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    }

    internal static ProcessStartInfo BuildStartInfo(string executablePath, string script, string tempDirectory)
    {
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var system32 = Path.Combine(winDir, "System32");
        var psDir = Path.Combine(system32, "WindowsPowerShell", "v1.0");
        var sysDrive = (Path.GetPathRoot(winDir) ?? "C:\\").TrimEnd('\\');
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

        var psi = new ProcessStartInfo
        {
            FileName = executablePath,
            Arguments = $"-NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = Encoding.ASCII,
            StandardOutputEncoding = Encoding.ASCII,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = system32,
        };

        psi.Environment.Clear();
        psi.Environment["SystemRoot"] = winDir;
        psi.Environment["windir"] = winDir;
        psi.Environment["SystemDrive"] = sysDrive;
        psi.Environment["TEMP"] = tempDirectory;
        psi.Environment["TMP"] = tempDirectory;
        psi.Environment["PATH"] = $"{system32};{psDir}";
        psi.Environment["PSModulePath"] = Path.Combine(psDir, "Modules");
        return psi;
    }

    private bool EnsureProcessStarted(out string error)
    {
        if (_process is not null && !_process.HasExited)
        {
            error = "";
            return true;
        }

        KillProcess();
        try
        {
            Directory.CreateDirectory(_tempDirectory);
            var psi = BuildStartInfo(_executablePath, _script, _tempDirectory);
            var proc = new Process { StartInfo = psi };
            proc.ErrorDataReceived += static (_, _) => { };
            if (!proc.Start())
            {
                proc.Dispose();
                error = "无法启动 Windows PowerShell 5.1 解析进程";
                return false;
            }

            proc.BeginErrorReadLine();
            _process = proc;
            error = "";
            return true;
        }
        catch (Exception ex)
        {
            error = $"启动 PowerShell 解析宿主失败: {ex.Message}";
            return false;
        }
    }

    private void KillProcess()
    {
        var proc = _process;
        _process = null;
        if (proc is null)
        {
            return;
        }

        try
        {
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(1000);
            }
        }
        catch
        {
            // 忽略退出竞态异常
        }
        finally
        {
            proc.Dispose();
        }
    }

    private sealed record ReadLineResult(string? Line, bool TimedOut, bool TooLarge, bool Cancelled);

    private static ReadLineResult ReadLineBoundedWithTimeout(StreamReader reader, int maxBytes, TimeSpan timeout, CancellationToken ct)
    {
        var task = Task.Run(() =>
        {
            var sb = new StringBuilder();
            var buf = new char[1];
            while (true)
            {
                var read = reader.Read(buf, 0, 1);
                if (read == 0)
                {
                    return (Line: sb.Length > 0 ? sb.ToString() : null, TooLarge: false);
                }

                var ch = buf[0];
                if (ch == '\n')
                {
                    if (sb.Length > 0 && sb[^1] == '\r')
                    {
                        sb.Length--;
                    }

                    return (Line: sb.ToString(), TooLarge: false);
                }

                if (sb.Length >= maxBytes)
                {
                    return (Line: (string?)null, TooLarge: true);
                }

                sb.Append(ch);
            }
        });

        try
        {
            if (!task.Wait(timeout, ct))
            {
                return new ReadLineResult(null, TimedOut: true, TooLarge: false, Cancelled: false);
            }
        }
        catch (OperationCanceledException)
        {
            return new ReadLineResult(null, TimedOut: false, TooLarge: false, Cancelled: true);
        }
        catch (AggregateException)
        {
            return new ReadLineResult(null, TimedOut: false, TooLarge: false, Cancelled: false);
        }

        var res = task.Result;
        return new ReadLineResult(res.Line, TimedOut: false, TooLarge: res.TooLarge, Cancelled: false);
    }

    private PsParseOutcome ParseResponseJson(string json, int expectedId)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("id", out var idProp)
                || idProp.ValueKind != JsonValueKind.Number
                || idProp.GetInt32() != expectedId)
            {
                KillProcess();
                return PsParseOutcome.Fail("ps_parser_bad_output", "PowerShell 解析宿主响应 id 不匹配");
            }

            if (!root.TryGetProperty("ok", out var okProp) || okProp.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                KillProcess();
                return PsParseOutcome.Fail("ps_parser_bad_output", "PowerShell 解析宿主响应缺少 ok 字段");
            }

            if (!okProp.GetBoolean())
            {
                var errs = ReadStringList(root, "errors");
                var msg = errs.Count > 0 ? string.Join("; ", errs) : "PowerShell 语法解析错误";
                return PsParseOutcome.Fail("ps_parse_error", msg);
            }

            if (!root.TryGetProperty("tree", out var treeEl) || treeEl.ValueKind != JsonValueKind.Object)
            {
                KillProcess();
                return PsParseOutcome.Fail("ps_parser_bad_output", "PowerShell 解析宿主响应缺少 tree 字段");
            }

            var tree = DeserializeTree(treeEl);
            return PsParseOutcome.Success(tree);
        }
        catch (Exception ex)
        {
            KillProcess();
            return PsParseOutcome.Fail("ps_parser_bad_output", $"PowerShell 解析宿主输出非法 JSON: {ex.GetType().Name}");
        }
    }

    private static PsSyntaxTree DeserializeTree(JsonElement treeEl)
    {
        var pipelines = new List<PsPipeline>();
        if (treeEl.TryGetProperty("pipelines", out var pipesEl) && pipesEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var p in pipesEl.EnumerateArray())
            {
                var elems = new List<PsPipelineElement>();
                if (p.TryGetProperty("elements", out var elsEl) && elsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var e in elsEl.EnumerateArray())
                    {
                        elems.Add(new PsPipelineElement(
                            GetBool(e, "isCommand"),
                            GetNullableString(e, "commandName"),
                            GetString(e, "rawText"),
                            GetBool(e, "isDynamicCommand"),
                            GetBool(e, "commandHasBacktick"),
                            GetBool(e, "commandHasSmartQuotes"),
                            ParseCallOp(GetString(e, "callOperator")),
                            ReadArgList(e, "args"),
                            ReadRedirections(e, "redirections")));
                    }
                }

                pipelines.Add(new PsPipeline(GetString(p, "rawText"), elems, GetBool(p, "inControlFlow")));
            }
        }

        var memberCalls = new List<PsMemberCall>();
        if (treeEl.TryGetProperty("memberCalls", out var mcEl) && mcEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var mc in mcEl.EnumerateArray())
            {
                memberCalls.Add(new PsMemberCall(
                    GetBool(mc, "isStatic"),
                    GetNullableString(mc, "typeName"),
                    GetString(mc, "targetText"),
                    GetNullableString(mc, "methodName"),
                    GetBool(mc, "methodIsDynamic"),
                    ReadArgList(mc, "arguments"),
                    GetString(mc, "rawText")));
            }
        }

        var memberAccesses = new List<PsMemberAccess>();
        if (treeEl.TryGetProperty("memberAccesses", out var maEl) && maEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var ma in maEl.EnumerateArray())
            {
                memberAccesses.Add(new PsMemberAccess(
                    GetString(ma, "targetText"),
                    GetNullableString(ma, "memberName"),
                    GetBool(ma, "memberIsDynamic"),
                    GetString(ma, "rawText")));
            }
        }

        var typeRefs = new List<PsTypeRef>();
        if (treeEl.TryGetProperty("typeRefs", out var trEl) && trEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var tr in trEl.EnumerateArray())
            {
                typeRefs.Add(new PsTypeRef(GetString(tr, "fullName"), GetString(tr, "rawText")));
            }
        }

        var variables = new List<PsVariableRef>();
        if (treeEl.TryGetProperty("variables", out var vrEl) && vrEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var vr in vrEl.EnumerateArray())
            {
                variables.Add(new PsVariableRef(
                    GetString(vr, "name"),
                    GetBool(vr, "splatted"),
                    GetString(vr, "rawText")));
            }
        }

        var stringOps = new List<PsStringOp>();
        if (treeEl.TryGetProperty("stringOps", out var soEl) && soEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var so in soEl.EnumerateArray())
            {
                stringOps.Add(new PsStringOp(
                    GetString(so, "operator"),
                    GetString(so, "rawText"),
                    GetBool(so, "involvesCharOrInt")));
            }
        }

        var stringLiterals = new List<PsStringLiteral>();
        if (treeEl.TryGetProperty("stringLiterals", out var slEl) && slEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var sl in slEl.EnumerateArray())
            {
                stringLiterals.Add(new PsStringLiteral(
                    GetString(sl, "value"),
                    GetString(sl, "rawText"),
                    GetBool(sl, "isExpandable"),
                    GetBool(sl, "isHereString"),
                    GetBool(sl, "hasSmartQuotes")));
            }
        }

        var assignments = new List<PsAssignment>();
        if (treeEl.TryGetProperty("assignments", out var asEl) && asEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var a in asEl.EnumerateArray())
            {
                assignments.Add(new PsAssignment(
                    GetString(a, "targetVar"),
                    GetNullableString(a, "rightLiteral"),
                    GetString(a, "rightText")));
            }
        }

        return new PsSyntaxTree(
            pipelines,
            memberCalls,
            memberAccesses,
            typeRefs,
            variables,
            stringOps,
            stringLiterals,
            assignments);
    }

    private static List<PsCommandArg> ReadArgList(JsonElement parent, string propName)
    {
        var list = new List<PsCommandArg>();
        if (!parent.TryGetProperty(propName, out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return list;
        }

        foreach (var a in arr.EnumerateArray())
        {
            list.Add(new PsCommandArg(
                ParseArgKind(GetString(a, "kind")),
                GetNullableString(a, "name"),
                GetNullableString(a, "value"),
                GetString(a, "rawText"),
                GetBool(a, "hasAttachedArg"),
                ParseArgKind(GetString(a, "attachedArgKind")),
                GetBool(a, "hasSubExpressions"),
                GetBool(a, "hasBacktick"),
                ReadStringList(a, "nestedVariables"),
                ReadStringList(a, "arrayElements")));
        }

        return list;
    }

    private static List<PsRedirection> ReadRedirections(JsonElement parent, string propName)
    {
        var list = new List<PsRedirection>();
        if (!parent.TryGetProperty(propName, out var arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return list;
        }

        foreach (var r in arr.EnumerateArray())
        {
            list.Add(new PsRedirection(
                GetBool(r, "isMerging"),
                GetString(r, "fromStream"),
                GetNullableString(r, "toStream"),
                GetBool(r, "append"),
                GetNullableString(r, "target"),
                GetBool(r, "targetIsDynamic"),
                GetString(r, "rawText")));
        }

        return list;
    }

    private static List<string> ReadStringList(JsonElement parent, string propName)
    {
        var list = new List<string>();
        if (!parent.TryGetProperty(propName, out var arr))
        {
            return list;
        }

        if (arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in arr.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    list.Add(item.GetString() ?? "");
                }
            }
        }
        else if (arr.ValueKind == JsonValueKind.String)
        {
            list.Add(arr.GetString() ?? "");
        }

        return list;
    }

    private static string GetString(JsonElement el, string prop)
    {
        return el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() ?? ""
            : "";
    }

    private static string? GetNullableString(JsonElement el, string prop)
    {
        return el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString()
            : null;
    }

    private static bool GetBool(JsonElement el, string prop)
    {
        return el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.True;
    }

    private static PsCallOperator ParseCallOp(string s) => s switch
    {
        "Ampersand" => PsCallOperator.Ampersand,
        "Dot" => PsCallOperator.Dot,
        _ => PsCallOperator.None,
    };

    private static PsArgKind ParseArgKind(string s) => s switch
    {
        "Parameter" => PsArgKind.Parameter,
        "Literal" => PsArgKind.Literal,
        "ExpandableString" => PsArgKind.ExpandableString,
        "Variable" => PsArgKind.Variable,
        "Splatting" => PsArgKind.Splatting,
        "ScriptBlock" => PsArgKind.ScriptBlock,
        "Array" => PsArgKind.Array,
        _ => PsArgKind.Dynamic,
    };
}
