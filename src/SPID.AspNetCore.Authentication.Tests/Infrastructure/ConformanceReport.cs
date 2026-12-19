using System.Text;

namespace SPID.AspNetCore.Authentication.Tests.Infrastructure;

internal sealed record Finding(bool Passed, string TestId, string Message, string Description, string Level);

/// <summary>The outcome of a conformance check: every verification of the technical rules is a finding.</summary>
internal sealed class ConformanceReport
{
    private readonly List<Finding> findings = [];

    public IReadOnlyList<Finding> Findings => findings;

    public IEnumerable<Finding> Errors => findings.Where(f => !f.Passed && f.Level == "error");

    public IEnumerable<Finding> Warnings => findings.Where(f => !f.Passed && f.Level == "warning");

    public bool IsCompliant => !Errors.Any();

    public void Check(bool condition, string message, string testId = "", object description = null, string level = "error")
        => findings.Add(new Finding(condition, testId, message, description?.ToString() ?? string.Empty, level));

    public void Merge(ConformanceReport other) => findings.AddRange(other.findings);

    public override string ToString()
    {
        var builder = new StringBuilder();
        builder.AppendLine($"{findings.Count(f => f.Passed)} checks passed, {Errors.Count()} errors, {Warnings.Count()} warnings");
        foreach (var finding in Errors)
        {
            builder.AppendLine($"  ERROR [{finding.TestId}] {finding.Message} {Shorten(finding.Description)}");
        }
        return builder.ToString();
    }

    private static string Shorten(string value) => value.Length > 200 ? value[..200] + "..." : value;
}
