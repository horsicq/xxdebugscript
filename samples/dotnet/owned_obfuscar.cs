using System;
namespace OwnedObfuscar
{
    public static class Program
    {
        public static int Multiply(int left, int right) { return left * right; }
        public static string Greeting(bool alternate)
        {
            return alternate ? "Alternate message: open source .NET" : "Hello from an owned .NET sample!";
        }
        public static int Main(string[] args)
        {
            bool alternate = args.Length != 0 && args[0] == "alternate";
            Console.WriteLine("Owned .NET obfuscation sample");
            Console.Write("answer=");
            Console.WriteLine(Multiply(alternate ? 9 : 6, 7));
            Console.WriteLine(Greeting(alternate));
            Console.WriteLine("Unicode: Привет, 世界 🌍");
            Console.WriteLine("Repeated marker");
            Console.WriteLine("Repeated marker");
            Console.WriteLine("");
            return 0;
        }
    }
}
