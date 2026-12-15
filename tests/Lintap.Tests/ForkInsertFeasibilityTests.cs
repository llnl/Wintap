using System;
using System.Diagnostics;
using System.IO;
using DuckDB.NET.Data;
using Xunit;
using Xunit.Abstractions;
using gov.llnl.wintap.core.infrastructure;
using gov.llnl.wintap.collect.models;

namespace Wintap.Tests
{
    public class ForkInsertFeasibilityTests
    {
        private readonly ITestOutputHelper output;
        public ForkInsertFeasibilityTests(ITestOutputHelper output) => this.output = output;

        private static bool Insert(DuckDBConnection db, string hash, bool returning)
        {
            if (!returning)
            {
                using var check = db.CreateCommand();
                check.CommandText = "SELECT COUNT(*) FROM births WHERE hash=$hash";
                check.Parameters.Add(new DuckDBParameter("hash", hash));
                if (Convert.ToInt64(check.ExecuteScalar()) != 0) return false;
            }
            bool inserted;
            using (var command = db.CreateCommand())
            {
                command.CommandText = "INSERT INTO births VALUES ($hash,$name,$birth)" +
                    (returning ? " ON CONFLICT(hash) DO NOTHING RETURNING hash" : "");
                command.Parameters.Add(new DuckDBParameter("hash", hash));
                command.Parameters.Add(new DuckDBParameter("name", "synthetic-process"));
                command.Parameters.Add(new DuckDBParameter("birth", new DateTime(2026, 1, 1)));
                if (returning)
                {
                    using var reader = command.ExecuteReader();
                    inserted = reader.Read();
                    if (inserted) Assert.Equal(hash, reader.GetString(0));
                    Assert.False(reader.Read());
                }
                else { command.ExecuteNonQuery(); inserted = true; }
            }
            // Statement and reader are both disposed before returning to publication.
            return inserted;
        }

        [Fact, Trait("Category", "lmb-04-feasibility")]
        public void ProductionShapeReturningCostVersusExistingForkPath()
        {
            string path = Path.Combine(Path.GetTempPath(), "fork-production-" + Guid.NewGuid() + ".duckdb");
            try
            {
                using var db = new DuckDBConnection("Data Source=" + path);
                db.Open();
                ProcessResolver.EnsureEventStoreTables(db);
                // Reverse order across rounds; no collector or public-path behavior change.
                for (int round = 0; round < 3; round++)
                foreach (bool returning in round % 2 == 0 ? new[] { true, false } : new[] { false, true })
                {
                    double inserts = 0, duplicates = 0;
                    for (int i = 0; i < 150; i++)
                    {
                        string hash = $"shape-{round}-{returning}-{i}";
                        var message = new WintapMessage(new DateTime(2026, 1, 1), 42, WintapMessage.MessageTypeEnum.Process);
                        message.PidHash = hash;
                        message.ActivityType = WintapMessage.ActivityTypeEnum.Start;
                        message.Process = new WintapMessage.ProcessObject { Name = "synthetic-process", ParentPID = 1,
                            Arguments = "PROC_START_SRC=sched_fork", ParentPidHash = "synthetic-parent" };
                        long start = Stopwatch.GetTimestamp();
                        bool inserted = returning ? ProductionInsert(db, hash) :
                            ProcessResolver.UpsertProcessStart(db, message, new DateTime(2026, 1, 1));
                        inserts += Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                        Assert.True(inserted);
                        start = Stopwatch.GetTimestamp();
                        inserted = returning ? ProductionInsert(db, hash) :
                            ProcessResolver.UpsertProcessStart(db, message, new DateTime(2026, 1, 1));
                        duplicates += Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                        Assert.False(inserted);
                    }
                    output.WriteLine($"production round={round} returning={returning} insert_n=150 total_ms={inserts:F3} duplicate_n=150 total_ms={duplicates:F3}");
                }
            }
            finally
            {
                if (File.Exists(path)) File.Delete(path);
                if (File.Exists(path + ".wal")) File.Delete(path + ".wal");
            }
        }

        private static bool ProductionInsert(DuckDBConnection db, string hash)
        {
            bool inserted;
            using (var command = db.CreateCommand())
            {
                command.CommandText = @"INSERT INTO process VALUES
                    ($hash,$parent,$pid,$ppid,$name,$path,$cmd,$birth,NULL,NULL,$source,$user,$md5,$sha)
                    ON CONFLICT(pid_hash) DO NOTHING RETURNING pid_hash";
                foreach (var pair in new (string, object)[] { ("hash", hash), ("parent", "synthetic-parent"),
                    ("pid",42), ("ppid",1), ("name","synthetic-process"), ("path",""), ("cmd",""),
                    ("birth",new DateTime(2026,1,1)), ("source","real_time"), ("user",""),
                    ("md5",DBNull.Value), ("sha",DBNull.Value) })
                    command.Parameters.Add(new DuckDBParameter(pair.Item1, pair.Item2));
                using var reader = command.ExecuteReader();
                inserted = reader.Read();
                if (inserted) Assert.Equal(hash, reader.GetString(0));
                Assert.False(reader.Read());
            }
            return inserted;
        }

        [Fact, Trait("Category", "lmb-04-feasibility")]
        public void FileBackedReturningCompletesBeforeVisibilityAndReopen()
        {
            string path = Path.Combine(Path.GetTempPath(), "fork-feasibility-" + Guid.NewGuid() + ".duckdb");
            try
            {
                using (var db = new DuckDBConnection("Data Source=" + path))
                {
                    db.Open();
                    using var schema = db.CreateCommand();
                    schema.CommandText = "CREATE TABLE births(hash VARCHAR PRIMARY KEY,name VARCHAR,birth TIMESTAMP)";
                    schema.ExecuteNonQuery();
                    Assert.True(Insert(db, "first", true));
                    Assert.False(Insert(db, "first", true));
                    using var observer = new DuckDBConnection("Data Source=" + path);
                    observer.Open();
                    using var read = observer.CreateCommand();
                    read.CommandText = "SELECT COUNT(*) FROM births WHERE hash='first' AND name='synthetic-process'";
                    Assert.Equal(1L, read.ExecuteScalar());
                    // Full operation timing: construction/binding/execution/result/disposal.
                    foreach (bool returning in new[] { false, true })
                    {
                        double inserts = 0, duplicates = 0;
                        for (int i = 0; i < 200; i++)
                        {
                            string hash = "case-" + returning + "-" + i;
                            long start = Stopwatch.GetTimestamp();
                            Assert.True(Insert(db, hash, returning));
                            inserts += Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                            start = Stopwatch.GetTimestamp();
                            Assert.False(Insert(db, hash, returning));
                            duplicates += Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                        }
                        output.WriteLine($"returning={returning}; insert_n=200 total_ms={inserts:F3}; duplicate_n=200 total_ms={duplicates:F3}; proxy_schema_only=true");
                    }
                }
                using var reopened = new DuckDBConnection("Data Source=" + path);
                reopened.Open();
                using var count = reopened.CreateCommand();
                count.CommandText = "SELECT COUNT(*) FROM births";
                Assert.Equal(401L, count.ExecuteScalar());
            }
            finally
            {
                if (File.Exists(path)) File.Delete(path);
                if (File.Exists(path + ".wal")) File.Delete(path + ".wal");
            }
        }
    }
}
