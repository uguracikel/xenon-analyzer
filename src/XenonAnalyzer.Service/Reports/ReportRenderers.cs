using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Xml;

namespace XenonAnalyzer.Service.Reports;

/// <summary>Yazdırılabilir, tek dosya HTML rapor (PDF de bundan üretilir).</summary>
public static class HtmlReportRenderer
{
    public static string Render(ReportDocument d)
    {
        static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
        var sb = new StringBuilder();
        sb.Append($"<!DOCTYPE html><html lang=\"{(d.Lang == "en" ? "en" : "tr")}\"><head><meta charset=\"utf-8\"><title>{E(d.Title)}</title><style>");
        sb.Append("""
            @page { size: A4; margin: 14mm 12mm; }
            * { box-sizing: border-box; }
            body { font-family: "Segoe UI", Arial, sans-serif; color: #111827; margin: 0; font-size: 11.5px; }
            .wrap { max-width: 1000px; margin: 0 auto; padding: 18px; }
            header { border-bottom: 3px solid #0e7490; padding-bottom: 10px; margin-bottom: 14px; display: flex; justify-content: space-between; align-items: flex-end; }
            h1 { font-size: 22px; margin: 0 0 4px; } .sub { color: #4b5563; }
            .brand { font-weight: 800; color: #0e7490; letter-spacing: .5px; }
            h2 { font-size: 15px; margin: 18px 0 8px; padding-bottom: 4px; border-bottom: 1px solid #e5e7eb; break-after: avoid; }
            section { break-inside: avoid-page; }
            .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 8px; }
            .kpi { border: 1px solid #e5e7eb; border-radius: 8px; padding: 8px 10px; border-left: 4px solid #94a3b8; }
            .kpi.danger { border-left-color: #e11d48; } .kpi.warn { border-left-color: #d97706; } .kpi.ok { border-left-color: #059669; }
            .kpi .v { font-size: 18px; font-weight: 700; } .kpi .l { color: #6b7280; font-size: 10.5px; }
            table { width: 100%; border-collapse: collapse; margin-top: 4px; }
            th { text-align: left; background: #f3f4f6; font-size: 10.5px; text-transform: uppercase; letter-spacing: .3px; color: #374151; }
            th, td { padding: 4px 6px; border-bottom: 1px solid #eef0f3; vertical-align: top; overflow-wrap: anywhere; }
            td.n, th.n { text-align: right; white-space: nowrap; }
            tr { break-inside: avoid; }
            .bars { margin: 6px 0 8px; } .bar { display: flex; align-items: center; gap: 8px; margin: 2px 0; }
            .bar .lb { width: 32%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
            .bar .tr { flex: 1; background: #f1f5f9; border-radius: 3px; height: 11px; }
            .bar .fl { background: #0891b2; height: 11px; border-radius: 3px; }
            .bar .vl { width: 80px; text-align: right; color: #374151; }
            .note { color: #6b7280; font-style: italic; margin: 4px 0; }
            footer { margin-top: 22px; padding-top: 8px; border-top: 1px solid #e5e7eb; color: #9ca3af; font-size: 10px; }
            """);
        sb.Append("</style></head><body><div class=\"wrap\">");
        sb.Append($"<header><div><h1>{E(d.Title)}</h1><div class=\"sub\">{E(d.Subtitle)}</div></div><div class=\"brand\">XENON ANALYZER</div></header>");
        foreach (var s in d.Sections)
        {
            sb.Append($"<section><h2>{E(s.Title)}</h2>");
            if (s.Kpis.Count > 0)
            {
                sb.Append("<div class=\"kpis\">");
                foreach (var k in s.Kpis) sb.Append($"<div class=\"kpi {E(k.Tone)}\"><div class=\"v\">{E(k.Value)}</div><div class=\"l\">{E(k.Label)}</div></div>");
                sb.Append("</div>");
            }
            if (s.Bars.Count > 0)
            {
                var max = Math.Max(1, s.Bars.Max(b => b.Value));
                sb.Append("<div class=\"bars\">");
                foreach (var b in s.Bars)
                    sb.Append($"<div class=\"bar\"><div class=\"lb\" title=\"{E(b.Label)}\">{E(b.Label)}</div><div class=\"tr\"><div class=\"fl\" style=\"width:{(b.Value / max * 100).ToString("0.#", CultureInfo.InvariantCulture)}%\"></div></div><div class=\"vl\">{E(b.Display)}</div></div>");
                sb.Append("</div>");
            }
            if (s.Table is { } t && t.Rows.Count > 0)
            {
                sb.Append("<table><thead><tr>");
                for (var i = 0; i < t.Headers.Length; i++) sb.Append($"<th class=\"{(t.NumericCols.Contains(i) ? "n" : "")}\">{E(t.Headers[i])}</th>");
                sb.Append("</tr></thead><tbody>");
                foreach (var row in t.Rows)
                {
                    sb.Append("<tr>");
                    for (var i = 0; i < row.Length; i++) sb.Append($"<td class=\"{(t.NumericCols.Contains(i) ? "n" : "")}\">{E(row[i])}</td>");
                    sb.Append("</tr>");
                }
                sb.Append("</tbody></table>");
            }
            if (!string.IsNullOrWhiteSpace(s.Note)) sb.Append($"<p class=\"note\">{E(s.Note)}</p>");
            sb.Append("</section>");
        }
        sb.Append($"<footer>{E(d.Footer)}</footer></div></body></html>");
        return sb.ToString();
    }
}

/// <summary>Bağımlılıksız, en sade .xlsx yazıcı (SpreadsheetML). Özet sayfası + bölüm başına bir sayfa.</summary>
public static class XlsxReportWriter
{
    public static void Write(ReportDocument d, string path)
    {
        var sheets = new List<(string Name, List<List<object?>> Rows, int HeaderRow, int[] Widths)>();

        // Özet sayfası: başlık + tüm göstergeler
        var summary = new List<List<object?>> { new() { d.Title }, new() { d.Subtitle }, new() };
        foreach (var s in d.Sections.Where(s => s.Kpis.Count > 0))
        {
            summary.Add([s.Title]);
            foreach (var k in s.Kpis) summary.Add([k.Label, k.Value]);
            summary.Add([]);
        }
        summary.Add([d.Footer]);
        sheets.Add((d.Lang == "en" ? "Summary" : "Özet", summary, -1, [48, 28]));

        foreach (var s in d.Sections.Where(s => s.Table is { Rows.Count: > 0 }))
        {
            var t = s.Table!;
            var rows = new List<List<object?>> { t.Headers.Cast<object?>().ToList() };
            for (var r = 0; r < t.Rows.Count; r++)
            {
                var row = new List<object?>();
                for (var c = 0; c < t.Rows[r].Length; c++)
                {
                    var raw = r < t.Raw.Count && c < t.Raw[r].Length ? t.Raw[r][c] : null;
                    row.Add(t.NumericCols.Contains(c) && raw is not null ? raw.Value : t.Rows[r][c]);
                }
                rows.Add(row);
            }
            var widths = Enumerable.Range(0, t.Headers.Length)
                .Select(c => Math.Clamp(t.Rows.Take(200).Select(rw => c < rw.Length ? rw[c].Length : 0).Append(t.Headers[c].Length).Max() + 2, 8, 70)).ToArray();
            sheets.Add((s.Title, rows, 0, widths));
        }

        // sayfa adları: en fazla 31 karakter, yasak karakter yok, benzersiz
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < sheets.Count; i++)
        {
            var n = new string(sheets[i].Name.Select(ch => "[]:*?/\\".Contains(ch) ? '-' : ch).ToArray()).Trim();
            if (n.Length == 0) n = "Sayfa";
            if (n.Length > 28) n = n[..28];
            var cand = n;
            for (var k = 2; !used.Add(cand); k++) cand = $"{n} {k}";
            sheets[i] = (cand, sheets[i].Rows, sheets[i].HeaderRow, sheets[i].Widths);
        }

        if (File.Exists(path)) File.Delete(path);
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        void Entry(string name, string content)
        {
            var e = zip.CreateEntry(name, CompressionLevel.Optimal);
            using var w = new StreamWriter(e.Open(), new UTF8Encoding(false));
            w.Write(content);
        }

        var ct = new StringBuilder("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>""");
        for (var i = 1; i <= sheets.Count; i++) ct.Append($"<Override PartName=\"/xl/worksheets/sheet{i}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>");
        ct.Append("</Types>");
        Entry("[Content_Types].xml", ct.ToString());
        Entry("_rels/.rels", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>""");

        var wb = new StringBuilder("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>""");
        var rels = new StringBuilder("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">""");
        for (var i = 1; i <= sheets.Count; i++)
        {
            wb.Append($"<sheet name=\"{X(sheets[i - 1].Name)}\" sheetId=\"{i}\" r:id=\"rId{i}\"/>");
            rels.Append($"<Relationship Id=\"rId{i}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{i}.xml\"/>");
        }
        wb.Append("</sheets></workbook>");
        rels.Append($"<Relationship Id=\"rId{sheets.Count + 1}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/></Relationships>");
        Entry("xl/workbook.xml", wb.ToString());
        Entry("xl/_rels/workbook.xml.rels", rels.ToString());
        // stiller: 0 normal, 1 kalın başlık (gri zemin), 2 binlik ayraçlı sayı, 3 büyük kalın başlık
        Entry("xl/styles.xml", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><numFmts count="1"><numFmt numFmtId="164" formatCode="#,##0.##"/></numFmts><fonts count="3"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="15"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFE5E7EB"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="4"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>""");

        for (var i = 0; i < sheets.Count; i++)
        {
            var (_, rows, headerRow, widths) = sheets[i];
            var sx = new StringBuilder("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">""");
            if (headerRow == 0) sx.Append("<sheetViews><sheetView workbookViewId=\"0\"><pane ySplit=\"1\" topLeftCell=\"A2\" activePane=\"bottomLeft\" state=\"frozen\"/></sheetView></sheetViews>");
            sx.Append("<cols>");
            for (var c = 0; c < widths.Length; c++) sx.Append($"<col min=\"{c + 1}\" max=\"{c + 1}\" width=\"{widths[c]}\" customWidth=\"1\"/>");
            sx.Append("</cols><sheetData>");
            for (var r = 0; r < rows.Count; r++)
            {
                sx.Append($"<row r=\"{r + 1}\">");
                for (var c = 0; c < rows[r].Count; c++)
                {
                    var refc = Col(c) + (r + 1);
                    var style = r == headerRow ? 1 : (i == 0 && r == 0) ? 3 : 0;
                    switch (rows[r][c])
                    {
                        case null: break;
                        case double v:
                            sx.Append($"<c r=\"{refc}\" s=\"{(style == 0 ? 2 : style)}\"><v>{v.ToString("R", CultureInfo.InvariantCulture)}</v></c>");
                            break;
                        case var o:
                            sx.Append($"<c r=\"{refc}\" t=\"inlineStr\" s=\"{style}\"><is><t xml:space=\"preserve\">{X(o.ToString())}</t></is></c>");
                            break;
                    }
                }
                sx.Append("</row>");
            }
            sx.Append("</sheetData>");
            if (headerRow == 0 && rows.Count > 1) sx.Append($"<autoFilter ref=\"A1:{Col(rows[0].Count - 1)}{rows.Count}\"/>");
            sx.Append("</worksheet>");
            Entry($"xl/worksheets/sheet{i + 1}.xml", sx.ToString());
        }
    }

    private static string Col(int c)
    {
        var s = "";
        for (c++; c > 0; c = (c - 1) / 26) s = (char)('A' + (c - 1) % 26) + s;
        return s;
    }

    /// <summary>XML'e güvenli metin: kaçış + XML 1.0'da geçersiz karakterleri at.</summary>
    private static string X(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var clean = new StringBuilder(s.Length);
        foreach (var ch in s) if (XmlConvert.IsXmlChar(ch)) clean.Append(ch);
        return WebUtility.HtmlEncode(clean.ToString()).Replace("&#39;", "&apos;");
    }
}

/// <summary>HTML → PDF: Windows'ta Microsoft Edge (her Windows'ta var) veya Chrome'un başsız modu.</summary>
public static class PdfRenderer
{
    public static string? FindBrowser()
    {
        var candidates = OperatingSystem.IsWindows()
            ? new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Google\Chrome\Application\chrome.exe"),
            }
            : ["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/microsoft-edge"];
        return candidates.FirstOrDefault(File.Exists);
    }

    public static async Task RenderAsync(string htmlPath, string pdfPath, CancellationToken ct)
    {
        var browser = FindBrowser() ?? throw new InvalidOperationException("PDF için Microsoft Edge veya Google Chrome bulunamadı. Rapor HTML ve Excel olarak üretildi.");
        var profile = Path.Combine(Path.GetTempPath(), "xenon-pdf-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(profile);
        try
        {
            var psi = new ProcessStartInfo(browser)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true,
            };
            foreach (var a in new[] { "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run", "--disable-extensions",
                         "--no-pdf-header-footer", "--print-to-pdf-no-header", $"--user-data-dir={profile}", $"--print-to-pdf={pdfPath}", new Uri(htmlPath).AbsoluteUri })
                psi.ArgumentList.Add(a);
            using var p = Process.Start(psi) ?? throw new InvalidOperationException("Tarayıcı başlatılamadı.");
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(90));
            _ = p.StandardOutput.ReadToEndAsync(cts.Token);
            var err = p.StandardError.ReadToEndAsync(cts.Token);
            try { await p.WaitForExitAsync(cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException)
            {
                try { p.Kill(true); } catch (InvalidOperationException) { }
                throw new InvalidOperationException("PDF oluşturma zaman aşımına uğradı.");
            }
            if (!File.Exists(pdfPath) || new FileInfo(pdfPath).Length < 500)
            {
                var e = await err.ConfigureAwait(false);
                throw new InvalidOperationException("PDF oluşturulamadı. " + (e.Length > 300 ? e[..300] : e));
            }
        }
        finally
        {
            try { Directory.Delete(profile, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
