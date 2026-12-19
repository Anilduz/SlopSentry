namespace SlopSentry.Tests;

public class PackageAnalyzerTests
{
    private static Finding Single(PackageReport report, string ruleId) =>
        Assert.Single(report.Findings, f => f.RuleId == ruleId);

    [Fact]
    public async Task Popular_verified_package_passes()
    {
        var report = await TestHost.CheckAsync("Newtonsoft.Json");

        Assert.Equal(Severity.Pass, report.Verdict);
        Assert.Empty(report.Findings);
        Assert.Equal("13.0.4", report.Facts!.ResolvedVersion);
        Assert.True(report.Facts.Verified);
        Assert.Equal(7_412_301_644, report.Facts.TotalDownloads);
    }

    [Fact]
    public async Task Missing_package_is_blocked_as_hallucinated_with_suggestion()
    {
        var report = await TestHost.CheckAsync("Newtonsoft.Jsonn");

        Assert.Equal(Severity.Block, report.Verdict);
        var finding = Single(report, Rules.NotFound.Id);
        Assert.Contains("does not exist", finding.Message);
        Assert.Equal("Newtonsoft.Json", finding.Suggestion);
    }

    [Fact]
    public async Task Missing_package_without_lookalike_still_gets_nearest_suggestion_or_none()
    {
        var report = await TestHost.CheckAsync("Totally.Made.Up.Library.For.Agents");

        Assert.Equal(Severity.Block, report.Verdict);
        Single(report, Rules.NotFound.Id);
    }

    [Fact]
    public async Task Missing_version_is_blocked_and_latest_is_suggested()
    {
        var report = await TestHost.CheckAsync("Newtonsoft.Json", "99.0.0");

        var finding = Single(report, Rules.VersionNotFound.Id);
        Assert.Equal(Severity.Block, finding.Severity);
        Assert.Equal("Newtonsoft.Json@13.0.4", finding.Suggestion);
    }

    [Fact]
    public async Task Version_is_matched_after_normalization()
    {
        var report = await TestHost.CheckAsync("Newtonsoft.Json", "13.0.1.0");

        Assert.DoesNotContain(report.Findings, f => f.RuleId == Rules.VersionNotFound.Id);
        Assert.Equal("13.0.1", report.Facts!.ResolvedVersion);
    }

    [Fact]
    public async Task Package_published_yesterday_is_blocked()
    {
        var report = await TestHost.CheckAsync("Contoso.FreshPkg");

        var finding = Single(report, Rules.NewPackage.Id);
        Assert.Equal(Severity.Block, finding.Severity);
        Assert.Contains("yesterday", finding.Message);
    }

    [Fact]
    public async Task Package_younger_than_warn_age_is_a_warning()
    {
        var report = await TestHost.CheckAsync("Contoso.YoungPkg");

        Assert.Equal(Severity.Warn, Single(report, Rules.NewPackage.Id).Severity);
        Assert.Equal(Severity.Warn, report.Verdict);
    }

    [Fact]
    public async Task Age_thresholds_are_configurable()
    {
        var options = TestHost.Options(o => o with { WarnAgeDays = 5, BlockAgeDays = 0 });
        var young = await TestHost.CheckAsync("Contoso.YoungPkg", options: options);
        var fresh = await TestHost.CheckAsync("Contoso.FreshPkg", options: options);

        Assert.DoesNotContain(young.Findings, f => f.RuleId == Rules.NewPackage.Id);
        Assert.Equal(Severity.Warn, Single(fresh, Rules.NewPackage.Id).Severity);
    }

    [Fact]
    public async Task Low_download_count_is_a_warning()
    {
        var report = await TestHost.CheckAsync("Contoso.Tiny");

        var finding = Single(report, Rules.LowDownloads.Id);
        Assert.Equal(Severity.Warn, finding.Severity);
        Assert.Contains("50", finding.Message);
    }

    [Fact]
    public async Task Existing_typosquat_of_popular_package_is_blocked()
    {
        var report = await TestHost.CheckAsync("Serilog.Sinks.Consol");

        var finding = Single(report, Rules.Lookalike.Id);
        Assert.Equal(Severity.Block, finding.Severity);
        Assert.Equal("Serilog.Sinks.Console", finding.Suggestion);
    }

    [Fact]
    public async Task Established_lookalike_is_downgraded_to_info()
    {
        var report = await TestHost.CheckAsync("AutoMaper");

        Assert.Equal(Severity.Info, Single(report, Rules.Lookalike.Id).Severity);
        Assert.Equal(Severity.Info, report.Verdict);
    }

    [Fact]
    public async Task Decorated_name_is_flagged_together_with_age_and_downloads()
    {
        var report = await TestHost.CheckAsync("Newtonsoft.Json.Official");

        Assert.Equal(Severity.Warn, Single(report, Rules.Lookalike.Id).Severity);
        Assert.Equal(Severity.Warn, Single(report, Rules.LowDownloads.Id).Severity);
        Assert.Contains(report.Findings, f => f.RuleId == Rules.NewPackage.Id);
        Assert.Equal("Newtonsoft.Json", report.Suggestion);
    }

    [Fact]
    public async Task Reserved_prefix_without_verified_owner_is_blocked()
    {
        var report = await TestHost.CheckAsync("Microsoft.Contoso.Helpers");

        var finding = Single(report, Rules.UnverifiedPrefix.Id);
        Assert.Equal(Severity.Block, finding.Severity);
        Assert.Contains("someone", finding.Message);
    }

    [Fact]
    public async Task Deprecated_version_warns_and_suggests_alternate()
    {
        var report = await TestHost.CheckAsync("WindowsAzure.Storage");

        var finding = Single(report, Rules.Deprecated.Id);
        Assert.Equal(Severity.Warn, finding.Severity);
        Assert.Equal("Azure.Storage.Common", finding.Suggestion);
    }

    [Fact]
    public async Task Vulnerable_version_warns_from_paged_registration()
    {
        var report = await TestHost.CheckAsync("System.Text.Encodings.Web", "4.5.0");

        var finding = Single(report, Rules.Vulnerable.Id);
        Assert.Equal(Severity.Warn, finding.Severity);
        Assert.Contains("critical", finding.Message);
        Assert.Contains("github.com/advisories", finding.Message);
    }

    [Fact]
    public async Task Vulnerabilities_can_be_configured_to_block()
    {
        var options = TestHost.Options(o => o with { BlockVulnerabilitySeverity = 2 });
        var report = await TestHost.CheckAsync("System.Text.Encodings.Web", "4.5.0", options);

        Assert.Equal(Severity.Block, Single(report, Rules.Vulnerable.Id).Severity);
    }

    [Fact]
    public async Task Fully_unlisted_package_warns()
    {
        var report = await TestHost.CheckAsync("Contoso.Unlisted");

        Assert.Contains("Every version", Single(report, Rules.Unlisted.Id).Message);
    }

    [Fact]
    public async Task Unlisted_version_warns_and_suggests_listed_one()
    {
        var report = await TestHost.CheckAsync("Contoso.Mixed", "1.1.0");

        var finding = Single(report, Rules.Unlisted.Id);
        Assert.Equal("Contoso.Mixed@1.0.0", finding.Suggestion);
    }

    [Fact]
    public async Task Non_ascii_homoglyph_id_is_blocked_without_network()
    {
        var (analyzer, handler) = TestHost.Analyzer();
        var report = await analyzer.AnalyzeAsync(new PackageQuery("Newtonsoft.Jsоn")); // Cyrillic о

        Assert.Equal(Severity.Block, report.Verdict);
        Assert.Equal("Newtonsoft.Json", Single(report, Rules.InvalidId.Id).Suggestion);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Allowlisted_package_is_not_looked_up()
    {
        var (analyzer, handler) = TestHost.Analyzer(allowlist: new Allowlist(["Contoso.*"]));
        var report = await analyzer.AnalyzeAsync(new PackageQuery("Contoso.FreshPkg"));

        Assert.True(report.Allowlisted);
        Assert.Equal(Severity.Pass, report.Verdict);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Feed_outage_is_a_warning_but_name_checks_still_run()
    {
        var handler = new FixtureHandler();
        handler.FailingUrls.Add("v3-flatcontainer/serilog.sinks.consol");
        var (analyzer, _) = TestHost.Analyzer(handler: handler);

        var report = await analyzer.AnalyzeAsync(new PackageQuery("Serilog.Sinks.Consol"));

        Assert.Equal(Severity.Warn, Single(report, Rules.LookupFailed.Id).Severity);
        Assert.Equal(Severity.Block, Single(report, Rules.Lookalike.Id).Severity);
    }

    [Fact]
    public async Task Unreachable_search_host_skips_download_checks_with_info()
    {
        var handler = new FixtureHandler();
        handler.UnreachableHosts.Add("azuresearch-usnc.nuget.org");
        var (analyzer, _) = TestHost.Analyzer(handler: handler);

        var report = await analyzer.AnalyzeAsync(new PackageQuery("Contoso.Tiny"));

        Assert.DoesNotContain(report.Findings, f => f.RuleId == Rules.LowDownloads.Id);
        Assert.Equal(Severity.Info, Single(report, Rules.LookupFailed.Id).Severity);
        Assert.Null(report.Facts!.TotalDownloads);
    }

    [Fact]
    public async Task Without_download_data_an_old_lookalike_is_capped_at_warning()
    {
        var handler = new FixtureHandler();
        handler.UnreachableHosts.Add("azuresearch-usnc.nuget.org");
        var (analyzer, _) = TestHost.Analyzer(handler: handler);

        var report = await analyzer.AnalyzeAsync(new PackageQuery("Serilog.Sinks.Consol"));

        Assert.Equal(Severity.Warn, Single(report, Rules.Lookalike.Id).Severity);
    }

    [Fact]
    public async Task AnalyzeMany_preserves_order()
    {
        var (analyzer, _) = TestHost.Analyzer();
        var ids = new[] { "Newtonsoft.Json", "Contoso.Tiny", "Nope.Nothing.Here", "Contoso.FreshPkg" };

        var reports = await analyzer.AnalyzeManyAsync(ids.Select(i => new PackageQuery(i)));

        Assert.Equal(ids, reports.Select(r => r.Query.Id));
    }
}
