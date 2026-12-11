using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class ZeltunRootDriverSetup
{
    private const string HardwareId = @"ROOT\mullvad-split-tunnel";
    private const string InstanceId = HardwareId + @"\0000";
    private static readonly Guid DeviceClass = new Guid("57465043-616c-6c6f-7574-5f636c617373");
    private static readonly IntPtr InvalidHandle = new IntPtr(-1);
    private const uint HardwareIdProperty = 1;
    private const uint RegisterDevice = 0x19;
    private const uint RemoveDevice = 5;
    private const int NoMoreItems = 259;
    private const int InsufficientBuffer = 122;
    private const int InvalidData = 13;

    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceInfo
    {
        internal uint Size;
        internal Guid Class;
        internal uint Instance;
        internal IntPtr Reserved;

        internal static DeviceInfo New()
        {
            return new DeviceInfo { Size = (uint)Marshal.SizeOf(typeof(DeviceInfo)) };
        }
    }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr SetupDiGetClassDevsW(ref Guid deviceClass, string enumerator, IntPtr owner, uint flags);

    [DllImport("setupapi.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid deviceClass, IntPtr owner);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool SetupDiCreateDeviceInfoW(
        IntPtr list, string id, ref Guid deviceClass, string description, IntPtr owner, uint flags, ref DeviceInfo info);

    [DllImport("setupapi.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInfo(IntPtr list, uint index, ref DeviceInfo info);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool SetupDiGetDeviceRegistryPropertyW(
        IntPtr list, ref DeviceInfo info, uint property, out uint type, [Out] byte[] buffer, uint bytes, out uint needed);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool SetupDiSetDeviceRegistryPropertyW(
        IntPtr list, ref DeviceInfo info, uint property, byte[] buffer, uint bytes);

    [DllImport("setupapi.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetupDiCallClassInstaller(uint action, IntPtr list, ref DeviceInfo info);

    [DllImport("setupapi.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr list);

    [DllImport("newdev.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool UpdateDriverForPlugAndPlayDevicesW(
        IntPtr owner, string hardwareId, string infPath, uint flags, [MarshalAs(UnmanagedType.Bool)] out bool restart);

    public static int CountRootDevices()
    {
        Guid deviceClass = DeviceClass;
        IntPtr list = SetupDiGetClassDevsW(ref deviceClass, "ROOT", IntPtr.Zero, 0);
        if (list == InvalidHandle)
            throw Failure("Enumerate root devices");

        try
        {
            int count = 0;
            for (uint index = 0; ; ++index)
            {
                DeviceInfo info = DeviceInfo.New();
                if (!SetupDiEnumDeviceInfo(list, index, ref info))
                {
                    if (Marshal.GetLastWin32Error() == NoMoreItems)
                        return count;
                    throw Failure("Enumerate Ghost Lane device instances");
                }

                uint type, size;
                if (!SetupDiGetDeviceRegistryPropertyW(list, ref info, HardwareIdProperty, out type, null, 0, out size))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == InvalidData)
                        continue;
                    if (error != InsufficientBuffer)
                        throw Failure("Read device hardware IDs");
                }
                if (size == 0)
                    continue;

                byte[] ids = new byte[size];
                if (!SetupDiGetDeviceRegistryPropertyW(list, ref info, HardwareIdProperty, out type, ids, size, out size))
                    throw Failure("Read device hardware IDs");

                if (Array.Exists(Encoding.Unicode.GetString(ids).Split('\0'),
                    id => String.Equals(id, HardwareId, StringComparison.OrdinalIgnoreCase)))
                    ++count;
            }
        }
        finally { SetupDiDestroyDeviceInfoList(list); }
    }

    public static bool Install(string infPath)
    {
        int count = CountRootDevices();
        if (count > 1)
            throw new InvalidOperationException("Multiple matching Ghost Lane root devices exist.");
        if (count == 1)
            return BindDriver(infPath);

        // The signed INF targets a root-enumerated PnP device. Staging the INF
        // alone leaves the driver in the store and does not create its service.
        Guid deviceClass = DeviceClass;
        IntPtr list = SetupDiCreateDeviceInfoList(ref deviceClass, IntPtr.Zero);
        if (list == InvalidHandle)
            throw Failure("Create a Ghost Lane PnP device list");
        try
        {
            DeviceInfo info = DeviceInfo.New();
            if (!SetupDiCreateDeviceInfoW(list, InstanceId, ref deviceClass, "Mullvad Split Tunnel Device", IntPtr.Zero, 0, ref info))
                throw Failure("Create the Ghost Lane root device");

            byte[] ids = Encoding.Unicode.GetBytes(HardwareId + "\0\0");
            if (!SetupDiSetDeviceRegistryPropertyW(list, ref info, HardwareIdProperty, ids, (uint)ids.Length))
                throw Failure("Assign the Ghost Lane hardware ID");
            if (!SetupDiCallClassInstaller(RegisterDevice, list, ref info))
                throw Failure("Register the Ghost Lane root device");
            try
            {
                return BindDriver(infPath);
            }
            catch
            {
                if (!SetupDiCallClassInstaller(RemoveDevice, list, ref info))
                    Console.Error.WriteLine(Failure("Remove the newly created Ghost Lane device").Message);
                throw;
            }
        }
        finally { SetupDiDestroyDeviceInfoList(list); }
    }

    private static bool BindDriver(string infPath)
    {
        bool restart;
        if (!UpdateDriverForPlugAndPlayDevicesW(IntPtr.Zero, HardwareId, infPath, 0, out restart))
            throw Failure("Install the signed Ghost Lane driver for its root device");
        return restart;
    }

    private static Win32Exception Failure(string operation)
    {
        var error = new Win32Exception(Marshal.GetLastWin32Error());
        return new Win32Exception(error.NativeErrorCode, operation + ": " + error.Message);
    }
}
