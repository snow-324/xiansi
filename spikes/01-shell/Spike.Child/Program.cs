// 模拟 Guard / Core：启动后每秒打一次心跳，直到被杀
var name = args.Length > 0 ? args[0] : "child";
Console.WriteLine($"{name} started pid={Environment.ProcessId}");
while (true) { await Task.Delay(1000); Console.WriteLine($"{name} tick"); }
