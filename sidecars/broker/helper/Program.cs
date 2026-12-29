using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;

namespace AgentElevation
{
    internal static class Program
    {
        public static int Main(string[] args)
        {
            try
            {
                UTF8Encoding utf8NoBom = new UTF8Encoding(false);
                Console.OutputEncoding = utf8NoBom;
                Console.SetError(new StreamWriter(Console.OpenStandardError(), utf8NoBom) { AutoFlush = true });

                if (args == null || args.Length == 0)
                {
                    Console.Error.WriteLine("Usage: AgentElevation.Helper.exe (--preflight-only [--runner <path>] | --interactive) [--cache-dir <dir>]");
                    return 1;
                }

                bool preflightOnly = false;
                bool interactive = false;
                bool hasRunner = false;
                string runnerPath = null;

                for (int i = 0; i < args.Length; i++)
                {
                    string arg = args[i] ?? string.Empty;
                    if (string.Equals(arg, "--preflight-only", StringComparison.Ordinal))
                    {
                        preflightOnly = true;
                    }
                    else if (string.Equals(arg, "--interactive", StringComparison.Ordinal))
                    {
                        interactive = true;
                    }
                    else if (string.Equals(arg, "--runner", StringComparison.Ordinal))
                    {
                        if (i + 1 >= args.Length)
                        {
                            Console.Error.WriteLine("Missing value for --runner.");
                            return 1;
                        }
                        hasRunner = true;
                        runnerPath = args[++i];
                    }
                    else if (string.Equals(arg, "--cache-dir", StringComparison.Ordinal))
                    {
                        if (i + 1 >= args.Length)
                        {
                            Console.Error.WriteLine("Missing value for --cache-dir.");
                            return 1;
                        }
                        i++;
                    }
                    else
                    {
                        Console.Error.WriteLine("Unknown argument: " + arg);
                        return 1;
                    }
                }

                if (preflightOnly == interactive || (interactive && hasRunner))
                {
                    Console.Error.WriteLine("Invalid mode combination: specify exactly one of --preflight-only or --interactive.");
                    return 1;
                }

                if (preflightOnly)
                {
                    PreflightResult pf = PreflightNative.Check(hasRunner ? runnerPath : PreflightNative.DefaultRunnerPath);
                    PreflightNative.WriteStdoutLine(pf.ToJson());
                    return 0;
                }

                return RunInteractive();
            }
            catch (Exception ex)
            {
                try { Console.Error.WriteLine("Fatal error: " + ex); } catch { }
                return 1;
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int RunInteractive()
        {
            using (BrokerEngine engine = new BrokerEngine())
            {
                engine.StartStdinReaderThread(null);
                return engine.RunMainLoop();
            }
        }
    }
}
