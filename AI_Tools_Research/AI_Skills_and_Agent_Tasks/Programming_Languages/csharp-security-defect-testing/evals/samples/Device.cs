using System;
using System.Device.Gpio;
using System.Device.Wifi;
using System.Diagnostics;
using nanoFramework.Hardware.Esp32;

namespace Plant.Samples;

// Planted defects: small devices.
public class Station
{
    private readonly GpioController gpio = new();                              // EXPECT CS-RES-03

    public void Loop()
    {
        var led = gpio.OpenPin(4, PinMode.Output);                             // EXPECT CS-EMB-04
        while (true)                                                           // EXPECT CS-EMB-03 CS-QLT-12
        {
            var buffer = new byte[512];                                        // EXPECT CS-EMB-01
            led.Toggle();
            Debug.WriteLine(buffer.Length.ToString());
        }
    }

    public void Join()
    {
        WifiNetworkHelper.ConnectDhcp("plant", "Water4711");                   // EXPECT CS-EMB-05
    }
}
