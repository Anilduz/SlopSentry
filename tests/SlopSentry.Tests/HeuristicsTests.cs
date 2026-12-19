using SlopSentry.Heuristics;

namespace SlopSentry.Tests;

public class NameSimilarityTests
{
    [Theory]
    [InlineData("Newtonsoft.Json", "Newtonsoft.Json", 0)]
    [InlineData("Newtonsoft.Json", "newtonsoft.json", 0)]
    [InlineData("Newtonsoft.Json", "Newtonsoft.Jsonn", 1)]
    [InlineData("Newtonsoft.Json", "Newtonsoft.Jsn", 1)]
    [InlineData("Newtonsoft.Json", "Newtonsoft.Josn", 1)] // transposition counts as one edit
    [InlineData("Serilog", "Serilgo", 1)]
    [InlineData("kitten", "sitting", 3)]
    public void Distance_is_case_insensitive_optimal_string_alignment(string a, string b, int expected) =>
        Assert.Equal(expected, NameSimilarity.Distance(a, b));

    [Fact]
    public void Distance_stops_early_above_the_budget() =>
        Assert.Equal(2, NameSimilarity.Distance("Microsoft.Extensions.Logging", "Totally.Different.Name", max: 1));

    [Theory]
    [InlineData("Newtonsoft.Jsоn")]   // Cyrillic о
    [InlineData("Newtonsoft.Js0n")]   // digit zero
    [InlineData("NewtonsoftJson")]    // separator removed
    [InlineData("Newtonsoft_Json")]
    [InlineData("Newtonsoft.Jsön")]   // diacritic
    public void Skeleton_folds_lookalikes(string spoof) =>
        Assert.Equal(NameSimilarity.Skeleton("Newtonsoft.Json"), NameSimilarity.Skeleton(spoof));

    [Fact]
    public void Skeleton_folds_rn_to_m_and_one_to_l()
    {
        Assert.Equal(NameSimilarity.Skeleton("Microsoft"), NameSimilarity.Skeleton("Rnicrosoft"));
        Assert.Equal(NameSimilarity.Skeleton("Serilog"), NameSimilarity.Skeleton("Seri1og"));
    }

    [Theory]
    [InlineData("Newtonsoft.Json", true)]
    [InlineData("xunit.runner.visualstudio", true)]
    [InlineData("BCrypt.Net-Next", true)]
    [InlineData("Foo..Bar", false)]
    [InlineData(".Foo", false)]
    [InlineData("Foo.", false)]
    [InlineData("Foo Bar", false)]
    [InlineData("Newtonsoft.Jsоn", false)]
    public void Package_id_grammar(string id, bool valid) =>
        Assert.Equal(valid, NameSimilarity.IsValidPackageId(id));
}

public class LookalikeDetectorTests
{
    private static readonly LookalikeDetector Detector = new();

    [Theory]
    [InlineData("Newtonsoft.Jsonn", LookalikeKind.Typo, "Newtonsoft.Json")]
    [InlineData("Microsoft.Extensions.Logging.Abstraction", LookalikeKind.Typo, "Microsoft.Extensions.Logging.Abstractions")]
    [InlineData("FluentValidaton", LookalikeKind.Typo, "FluentValidation")]
    [InlineData("Newtonsoft-Json", LookalikeKind.SeparatorSwap, "Newtonsoft.Json")]
    [InlineData("MicrosoftExtensions.Logging", LookalikeKind.SeparatorSwap, "Microsoft.Extensions.Logging")]
    [InlineData("Newtonsoft.Js0n", LookalikeKind.Homoglyph, "Newtonsoft.Json")]
    [InlineData("Seri1og", LookalikeKind.Homoglyph, "Serilog")]
    [InlineData("Json.Newtonsoft", LookalikeKind.Reordered, "Newtonsoft.Json")]
    [InlineData("Newtonsoft.Json.Official", LookalikeKind.Decorated, "Newtonsoft.Json")]
    [InlineData("EntityFrameworkCore.SqlServer", LookalikeKind.MissingPrefix, "Microsoft.EntityFrameworkCore.SqlServer")]
    public void Detects_near_misses_of_popular_packages(string id, LookalikeKind kind, string target)
    {
        var match = Detector.Detect(id);

        Assert.NotNull(match);
        Assert.Equal(kind, match.Kind);
        Assert.Equal(target, match.Target);
    }

    [Theory]
    [InlineData("Microsft.Contoso.Widgets", "Microsoft.")]
    [InlineData("Sytem.Contoso.Widgets", "System.")]
    [InlineData("Microsoft.Extentions.Contoso", "Microsoft.Extensions.")]
    public void Detects_misspelt_vendor_prefixes(string id, string prefix)
    {
        var match = Detector.Detect(id);

        Assert.NotNull(match);
        Assert.Equal(LookalikeKind.PrefixTypo, match.Kind);
        Assert.Equal(prefix, match.Target);
    }

    [Fact]
    public void Glued_vendor_prefix_is_detected() =>
        Assert.Equal(LookalikeKind.PrefixGlued, Detector.Detect("MicrosoftContosoWidgets.Http")?.Kind);

    [Theory]
    [InlineData("Newtonsoft.Json")]
    [InlineData("newtonsoft.json")]
    [InlineData("Microsoft.Extensions.Logging.Abstractions")]
    [InlineData("Contoso.Widgets")]
    [InlineData("Microsoft.NETFramework.ReferenceAssemblies.net48")] // digit-only variant of a popular id
    [InlineData("AWSSDK.ECS")]                                       // short acronym sibling of AWSSDK.EC2
    [InlineData("Serilog.Sinks.Seq")]
    [InlineData("Moq")]
    public void Leaves_legitimate_ids_alone(string id) => Assert.Null(Detector.Detect(id));

    [Fact]
    public void Nearest_ranks_by_distance_then_popularity()
    {
        var nearest = Detector.Nearest("Microsoft.Extensions.Loging");

        Assert.Equal("Microsoft.Extensions.Logging", nearest[0]);
    }

    [Fact]
    public void Embedded_popular_list_is_large_and_contains_hidden_dependency_packages()
    {
        var popular = PopularPackages.Default;

        Assert.True(popular.Ids.Count >= 1000);
        Assert.True(popular.Contains("Microsoft.Extensions.Logging.Abstractions"));
        Assert.True(popular.Contains("Microsoft.NET.Test.Sdk"));
        Assert.Contains("microsoft.extensions", popular.Families);
    }
}
