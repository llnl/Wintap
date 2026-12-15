using System;
using gov.llnl.wintap.core.infrastructure;
using Xunit;

namespace Lintap.Tests
{
    [Trait("TestKind", "unit"), Trait("Execution", "synthetic")]
    public class LinuxSensorDiagnosticsTests
    {
        [Theory]
        [InlineData(0, "<=0")]
        [InlineData(1, "<=1")]
        [InlineData(1000, "<=1000")]
        [InlineData(5001, ">5000")]
        public void DiagnosticHistogramUsesBoundedBuckets(long milliseconds, string expected)
        {
            Assert.Equal(expected, LinuxSensorDiagnostics.BucketLabelForMilliseconds(milliseconds));
        }
    }
}
