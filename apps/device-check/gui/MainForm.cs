using System.Diagnostics;
using System.Text;
using DeviceCheck.Core;

namespace DeviceCheck;

public sealed class MainForm : Form
{
    private static readonly Color OkBack = Color.FromArgb(222, 242, 226), InfoBack = Color.FromArgb(226, 237, 250),
        WarnBack = Color.FromArgb(255, 241, 200), FailBack = Color.FromArgb(250, 220, 218), GreyBack = Color.FromArgb(238, 238, 238);

    private readonly TextBox _host = new() { Width = 170, PlaceholderText = "IP address or name" };
    private readonly ComboBox _profile = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 215 };
    private readonly TextBox _community = new() { Width = 90, Text = "public" };
    private readonly NumericUpDown _timeout = new() { Minimum = 300, Maximum = 20000, Value = 1500, Increment = 250, Width = 70 };
    private readonly Button _scan = new() { Text = "Check", Width = 90, Height = 28 };
    private readonly Button _cancel = new() { Text = "Cancel", Width = 80, Height = 28, Enabled = false };
    private readonly Label _desc = new() { AutoSize = true, MaximumSize = new Size(1100, 0), ForeColor = SystemColors.GrayText };

    private readonly Label _headline = new() { Dock = DockStyle.Fill, Font = new Font("Segoe UI", 13f, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(10, 0, 0, 0) };
    private readonly DataGridView _findings = NewGrid();
    private readonly DataGridView _ports = NewGrid();
    private readonly TextBox _details = new() { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Font = new Font(FontFamily.GenericMonospace, 9f) };
    private readonly TextBox _about = new() { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Font = new Font(FontFamily.GenericMonospace, 9f) };

    private readonly Button _copy = new() { Text = "Copy report", AutoSize = true };
    private readonly Button _ticket = new() { Text = "Copy ticket text", AutoSize = true };
    private readonly Button _csv = new() { Text = "Export CSV...", AutoSize = true };
    private readonly Button _txt = new() { Text = "Export text...", AutoSize = true };
    private readonly Button _custom = new() { Text = "Customise profile...", AutoSize = true };
    private readonly Button _reload = new() { Text = "Reload profiles", AutoSize = true };

    private readonly ToolStripStatusLabel _status = new("Enter an address, pick what it is, and press Check.");
    private readonly ToolStripProgressBar _bar = new() { Style = ProgressBarStyle.Marquee, Visible = false, MarqueeAnimationSpeed = 30 };

    private List<Profile> _profiles = new();
    private readonly Dictionary<string, int> _portRow = new();
    private ScanReport? _report;
    private CancellationTokenSource? _cts;

    public MainForm(string[] args)
    {
        Text = "Device Check";
        Width = 1150; Height = 760; MinimumSize = new Size(820, 520);
        StartPosition = FormStartPosition.CenterScreen;

        // ---- top bar
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8, 8, 8, 0), WrapContents = true };
        top.Controls.Add(Lbl("Device"));
        top.Controls.Add(_host);
        top.Controls.Add(Lbl("It is a"));
        top.Controls.Add(_profile);
        top.Controls.Add(Lbl("SNMP community"));
        top.Controls.Add(_community);
        top.Controls.Add(Lbl("Timeout ms"));
        top.Controls.Add(_timeout);
        top.Controls.Add(_scan);
        top.Controls.Add(_cancel);
        var descPanel = new Panel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(10, 4, 10, 4) };
        descPanel.Controls.Add(_desc);

        // ---- verdict tab
        var headPanel = new Panel { Dock = DockStyle.Top, Height = 46, BackColor = GreyBack };
        headPanel.Controls.Add(_headline);
        _headline.Text = "No check run yet";
        ConfigureFindings();
        var verdictTab = new TabPage("Verdict");
        verdictTab.Controls.Add(_findings);
        verdictTab.Controls.Add(headPanel);

        // ---- ports tab
        ConfigurePorts();
        var portsTab = new TabPage("Ports");
        portsTab.Controls.Add(_ports);

        var detailsTab = new TabPage("Details") { };
        detailsTab.Controls.Add(_details);
        var aboutTab = new TabPage("About this profile");
        aboutTab.Controls.Add(_about);

        var tabs = new TabControl { Dock = DockStyle.Fill };
        tabs.TabPages.AddRange(new[] { verdictTab, portsTab, detailsTab, aboutTab });
        tabs.SelectedIndexChanged += (_, _) => BeginInvoke(() => { _ports.CurrentCell = null; _ports.ClearSelection(); _findings.CurrentCell = null; _findings.ClearSelection(); _details.Select(0, 0); _about.Select(0, 0); });

        // ---- bottom bar
        var bottom = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6) };
        bottom.Controls.AddRange(new Control[] { _copy, _ticket, _csv, _txt, _custom, _reload });
        var strip = new StatusStrip();
        strip.Items.Add(_status);
        strip.Items.Add(_bar);

        Controls.Add(tabs);
        Controls.Add(bottom);
        Controls.Add(strip);
        Controls.Add(descPanel);
        Controls.Add(top);

        AcceptButton = _scan;
        _scan.Click += async (_, _) => await ScanAsync();
        _cancel.Click += (_, _) => _cts?.Cancel();
        _profile.SelectedIndexChanged += (_, _) => ProfileChanged();
        _copy.Click += (_, _) => CopyText(_report == null ? null : Report.ToText(_report));
        _ticket.Click += (_, _) => CopyText(_report == null ? null : Report.ToTicket(_report));
        _csv.Click += (_, _) => Export(".csv", "CSV file|*.csv", r => Report.ToCsv(r));
        _txt.Click += (_, _) => Export(".txt", "Text file|*.txt", r => Report.ToText(r));
        _custom.Click += (_, _) => Customise();
        _reload.Click += (_, _) => LoadProfiles(_profile.SelectedItem?.ToString());
        SetResultButtons(false);

        LoadProfiles(null);

        // command line: DeviceCheck.exe <host> [profile name] [timeout ms]  starts a check straight away
        if (args.Length >= 1) _host.Text = args[0];
        if (args.Length >= 2)
        {
            var match = _profiles.FirstOrDefault(p => p.Name.Contains(args[1], StringComparison.OrdinalIgnoreCase));
            if (match != null) _profile.SelectedItem = match;
        }
        if (args.Length >= 3 && int.TryParse(args[2], out int ms)) _timeout.Value = Math.Clamp(ms, (int)_timeout.Minimum, (int)_timeout.Maximum);
        if (args.Length >= 1) Shown += async (_, _) => await ScanAsync();
    }

    private static Label Lbl(string t) => new() { Text = t, AutoSize = true, Margin = new Padding(8, 7, 2, 0) };

    private static DataGridView NewGrid() => new()
    {
        Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false,
        SelectionMode = DataGridViewSelectionMode.FullRowSelect, AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells,
        BackgroundColor = SystemColors.Window, BorderStyle = BorderStyle.None, MultiSelect = true,
        EnableHeadersVisualStyles = true, ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize,
        DefaultCellStyle = { WrapMode = DataGridViewTriState.True, Padding = new Padding(2, 3, 2, 3) },
    };

    private void ConfigureFindings()
    {
        _findings.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Result", Width = 70, AutoSizeMode = DataGridViewAutoSizeColumnMode.None });
        _findings.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Check", Width = 260, AutoSizeMode = DataGridViewAutoSizeColumnMode.None });
        _findings.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "What it means", AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill });
    }

    private void ConfigurePorts()
    {
        void C(string h, int w, bool fill = false) => _ports.Columns.Add(new DataGridViewTextBoxColumn
        { HeaderText = h, Width = w, AutoSizeMode = fill ? DataGridViewAutoSizeColumnMode.Fill : DataGridViewAutoSizeColumnMode.None, FillWeight = 100 });
        C("Port", 75); C("Service", 165); C("Result", 125); C("ms", 40); C("Banner / detail", 140); C("Used for", 235); C("What the result means", 100, true);
    }

    // ------------------------------------------------------------ profiles
    private void LoadProfiles(string? keepName)
    {
        var (list, warnings) = ProfileStore.LoadAll(ProfileStore.DefaultUserFolder);
        _profiles = list;
        _profile.Items.Clear();
        foreach (var p in _profiles) _profile.Items.Add(p);
        var sel = _profiles.FirstOrDefault(p => p.Name == keepName) ?? _profiles.FirstOrDefault();
        if (sel != null) _profile.SelectedItem = sel;
        if (warnings.Count > 0)
            MessageBox.Show(this, "Some of your profile files were skipped:\r\n\r\n" + string.Join("\r\n", warnings), "Device Check", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        if (keepName != null) _status.Text = $"Loaded {_profiles.Count} profiles.";
    }

    private Profile? Selected => _profile.SelectedItem as Profile;

    private void ProfileChanged()
    {
        var p = Selected;
        if (p == null) return;
        _desc.Text = p.Description + (p.Source != "built-in" ? $"   [{p.Source}]" : "");
        ShowPlannedPorts(p);
        var sb = new StringBuilder();
        sb.AppendLine(p.Name).AppendLine(new string('=', p.Name.Length)).AppendLine(p.Description).AppendLine();
        sb.AppendLine("Ports checked:");
        foreach (var d in p.Ports) sb.AppendLine($"  {d.Key,-9} {d.Name,-26} {d.Purpose}");
        sb.AppendLine().AppendLine("What the verdict looks at:");
        foreach (var c in p.Capabilities) sb.AppendLine($"  {c.Name}  [if missing: {c.Level}]  needs one of: {string.Join(", ", c.AnyOf)}");
        sb.AppendLine().AppendLine("Extra checks: " + (p.Inspectors.Count == 0 ? "none" : string.Join(", ", p.Inspectors)));
        sb.AppendLine().AppendLine($"Source: {p.Source}");
        sb.AppendLine($"Your own profiles go in: {ProfileStore.DefaultUserFolder}");
        _about.Text = sb.ToString();
    }

    private void ShowPlannedPorts(Profile p)
    {
        _ports.Rows.Clear(); _portRow.Clear();
        foreach (var d in p.Ports)
        {
            int i = _ports.Rows.Add(d.Key, d.Name, "not checked yet", "", "", d.Purpose, "");
            _portRow[d.Key] = i;
            _ports.Rows[i].DefaultCellStyle.ForeColor = SystemColors.GrayText;
        }
    }

    private void Customise()
    {
        var p = Selected;
        if (p == null) return;
        try
        {
            Directory.CreateDirectory(ProfileStore.DefaultUserFolder);
            var copy = ProfileStore.Parse(ProfileStore.ToJson(p));
            copy.Name = p.Name + " (custom)";
            string file = Path.Combine(ProfileStore.DefaultUserFolder, SafeFile(copy.Name) + ".json");
            if (File.Exists(file) && MessageBox.Show(this, $"{Path.GetFileName(file)} already exists. Overwrite it?", "Device Check", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            File.WriteAllText(file, ProfileStore.ToJson(copy));
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{file}\"") { UseShellExecute = true });
            _status.Text = "Saved a copy you can edit. Change the file, then press 'Reload profiles'.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(this, ex.Message, "Device Check", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private static string SafeFile(string s) => string.Concat(s.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));

    // ------------------------------------------------------------ scanning
    private async Task ScanAsync()
    {
        var profile = Selected;
        if (profile == null || _cts != null) return;
        string host = _host.Text.Trim();
        if (host.Length == 0) { _status.Text = "Type the device's IP address or name first."; _host.Focus(); return; }

        _cts = new CancellationTokenSource();
        SetBusy(true);
        _report = null;
        SetResultButtons(false);
        _findings.Rows.Clear(); _details.Clear();
        _headline.Text = "Checking...";
        _headline.Parent!.BackColor = GreyBack;
        ShowPlannedPorts(profile);
        foreach (DataGridViewRow r in _ports.Rows) r.Cells[2].Value = "waiting...";

        var opt = new ScanOptions { Timeout = TimeSpan.FromMilliseconds((double)_timeout.Value), Community = _community.Text.Trim().Length == 0 ? "public" : _community.Text.Trim() };
        var status = new Progress<string>(s => _status.Text = s);
        var portProgress = new Progress<PortResult>(ShowPort);
        try
        {
            var report = await Task.Run(() => DeviceChecker.RunAsync(host, profile, opt, status, portProgress, _cts.Token));
            _report = report;
            ShowReport(report);
            SetResultButtons(true);
        }
        catch (OperationCanceledException)
        {
            _headline.Text = "Cancelled";
            _status.Text = "Cancelled.";
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            _headline.Text = "Could not run the check";
            _headline.Parent!.BackColor = FailBack;
            _status.Text = ex.Message;
            _findings.Rows.Add("FAIL", "Could not start", ex.Message);
            _findings.Rows[0].DefaultCellStyle.BackColor = FailBack;
        }
        finally
        {
            _cts.Dispose(); _cts = null;
            SetBusy(false);
        }
    }

    private void ShowPort(PortResult r)
    {
        if (!_portRow.TryGetValue(r.Def.Key, out int i) || i >= _ports.Rows.Count) return;
        var row = _ports.Rows[i];
        row.Cells[2].Value = Verdict.Describe(r.State);
        row.Cells[3].Value = r.LatencyMs?.ToString() ?? "";
        row.Cells[4].Value = r.Banner ?? r.Detail ?? "";
        row.Cells[6].Value = r.Explanation;
        row.DefaultCellStyle.ForeColor = SystemColors.WindowText;
        row.DefaultCellStyle.BackColor = r.State switch
        {
            PortState.Open => OkBack,
            PortState.Closed => InfoBack,
            PortState.Filtered or PortState.Unreachable => WarnBack,
            _ => GreyBack,
        };
    }

    private void ShowReport(ScanReport r)
    {
        // port grid: make sure every row has its final colouring (cancelled scans leave some)
        foreach (var p in r.Ports) ShowPort(p);

        _findings.Rows.Clear();
        foreach (var f in r.Findings)
        {
            int i = _findings.Rows.Add(Report.Label(f.Severity), f.Title, f.Detail);
            _findings.Rows[i].DefaultCellStyle.BackColor = SeverityBack(f.Severity);
        }
        _findings.ClearSelection();
        _headline.Text = Verdict.Headline(r.Findings) + $"   ({r.Target}" + (r.Address != null && r.Address.ToString() != r.Target ? $" = {r.Address}" : "") + ")";
        _headline.Parent!.BackColor = SeverityBack(r.Worst);

        var sb = new StringBuilder();
        foreach (var i in r.Inspections.Where(i => !i.Skipped))
        {
            sb.AppendLine($"== {i.Name}: {i.Summary}");
            foreach (var d in i.Details) sb.AppendLine($"   {d.Key}: {d.Value}");
            if (i.Advice != null && !i.Ok) sb.AppendLine("   Advice: " + i.Advice);
            sb.AppendLine();
        }
        var skipped = r.Inspections.Where(i => i.Skipped).Select(i => $"{i.Name} ({i.Summary})").ToList();
        if (skipped.Count > 0) sb.AppendLine("Not run: " + string.Join("; ", skipped));
        _details.Text = sb.ToString();
        _ports.ClearSelection();
        _status.Text = "Done: " + Verdict.Headline(r.Findings) + ".";
    }

    private static Color SeverityBack(Severity s) => s switch { Severity.Ok => OkBack, Severity.Info => InfoBack, Severity.Warn => WarnBack, _ => FailBack };

    private void SetBusy(bool busy)
    {
        _scan.Enabled = !busy; _cancel.Enabled = busy;
        _host.Enabled = !busy; _profile.Enabled = !busy; _community.Enabled = !busy; _timeout.Enabled = !busy;
        _bar.Visible = busy;
    }

    private void SetResultButtons(bool on) { _copy.Enabled = _ticket.Enabled = _csv.Enabled = _txt.Enabled = on; }

    // ------------------------------------------------------------ copy / export
    private void CopyText(string? text)
    {
        if (text == null) return;
        try { Clipboard.SetText(text); _status.Text = "Copied to the clipboard."; }
        catch (System.Runtime.InteropServices.ExternalException) { _status.Text = "The clipboard is busy; try again."; }
    }

    private void Export(string ext, string filter, Func<ScanReport, string> render)
    {
        if (_report == null) return;
        using var dlg = new SaveFileDialog { Filter = filter, DefaultExt = ext, FileName = $"device-check-{SafeFile(_report.Target)}-{DateTime.Now:yyyyMMdd-HHmm}{ext}" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            File.WriteAllText(dlg.FileName, render(_report), new UTF8Encoding(true));
            _status.Text = "Saved " + dlg.FileName;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(this, ex.Message, "Device Check", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        _cts?.Cancel();
        base.OnFormClosing(e);
    }
}
