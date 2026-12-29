using System.Iec61131Lib;
using System.Threading;
using Eclr;

namespace Plant.Samples;

// Planted defects: a C# function block in the cycle of a controller.
[Program]
public class TankProgram
{
    [Input] public double Level;
    [Output] public bool Full;

    [Execution]
    public void Execute()
    {
        Full = Level > 95.0;                                                   // EXPECT CS-QLT-15
        Thread.Sleep(5);                                                       // EXPECT CS-EMB-02
    }
}
