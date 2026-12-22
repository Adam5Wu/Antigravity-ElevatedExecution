using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace AgentElevation
{
    /// <summary>Single UTF-8 stdout writer + JSON codec shared by every phase (broker JSONL protocol).</summary>
    public static class HelperIo
    {
        private static readonly object Gate = new object();
        private static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(false);
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 16777216 };
        private static Stream _out;

        public static void WriteLine(string line)
        {
            byte[] bytes = Utf8NoBom.GetBytes((line ?? string.Empty) + "\n");
            lock (Gate)
            {
                if (_out == null) _out = Console.OpenStandardOutput();
                _out.Write(bytes, 0, bytes.Length);
                _out.Flush();
            }
        }

        public static void WriteJson(Dictionary<string, object> payload)
        {
            string line;
            lock (Gate) { line = Json.Serialize(payload); }
            WriteLine(line);
        }

        public static object Parse(string json)
        {
            lock (Gate) { return Json.DeserializeObject(json); }
        }

        public static void Flush()
        {
            lock (Gate)
            {
                if (_out != null) { try { _out.Flush(); } catch { } }
            }
        }
    }
}
