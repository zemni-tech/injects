# language: PowerShell, file: inject.ps1
# Manual-maps client.dll into Minecraft's javaw.exe. No DLL touches the disk.
# Upload THIS file + client.dll + config.json to the SAME folder in your cloud repo,
# then point launch.cmd at the raw URL of this file.

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

# cloud: zemni-tech/injects @ main
# dll served from a GitHub Release asset (bypasses 25MB file-upload cap)
$dllUrl = 'https://github.com/zemni-tech/injects/releases/download/v1/client.dll'
$cfgUrl = 'https://raw.githubusercontent.com/zemni-tech/injects/main/config.json'

$cs = @'
using System;
using System.Runtime.InteropServices;

public static class ManualMapper
{
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr, UIntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, UIntPtr size, out UIntPtr written);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, UIntPtr size, out UIntPtr read);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr attr, UIntPtr stack, IntPtr start, IntPtr param, uint flags, out uint tid);
    [DllImport("kernel32.dll")]
    static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Ansi)]
    static extern IntPtr LoadLibraryA(string name);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Ansi)]
    static extern IntPtr GetProcAddress(IntPtr mod, string name);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr GetProcAddress(IntPtr mod, IntPtr ordinal);

    const uint PROCESS_ALL_ACCESS = 0x1F0FFF;
    const uint MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000;
    const uint PAGE_EXECUTE_READWRITE = 0x40;

    public static bool Inject(int pid, byte[] dll)
    {
        IntPtr h = OpenProcess(PROCESS_ALL_ACCESS, false, pid);
        if (h == IntPtr.Zero) return false;
        try { return Map(h, dll); }
        finally { CloseHandle(h); }
    }

    static bool Map(IntPtr h, byte[] dll)
    {
        int nt = BitConverter.ToInt32(dll, 0x3C);
        int opt = nt + 24;
        bool is64 = BitConverter.ToUInt16(dll, opt) == 0x20B;
        long imageBase = is64 ? BitConverter.ToInt64(dll, opt + 24) : (long)BitConverter.ToInt32(dll, opt + 28);
        int sizeOfImage = BitConverter.ToInt32(dll, opt + 56);
        int sizeOfHeaders = BitConverter.ToInt32(dll, opt + 60);
        int entryRva = BitConverter.ToInt32(dll, opt + 16);
        int numSections = BitConverter.ToInt16(dll, nt + 6);
        int sizeOfOpt = BitConverter.ToInt16(dll, nt + 20);
        int sectionsOff = opt + sizeOfOpt;
        int dd = opt + (is64 ? 112 : 96);
        int importRva = BitConverter.ToInt32(dll, dd + 8);
        int relocRva  = BitConverter.ToInt32(dll, dd + 40);

        IntPtr alloc = VirtualAllocEx(h, IntPtr.Zero, (UIntPtr)(uint)sizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (alloc == IntPtr.Zero) return false;

        byte[] headers = new byte[sizeOfHeaders];
        Array.Copy(dll, headers, sizeOfHeaders);
        Write(h, alloc, headers);

        for (int i = 0; i < numSections; i++)
        {
            int s = sectionsOff + i * 40;
            int virtSize = BitConverter.ToInt32(dll, s + 8);
            int virtAddr = BitConverter.ToInt32(dll, s + 12);
            int rawSize  = BitConverter.ToInt32(dll, s + 16);
            int rawPtr   = BitConverter.ToInt32(dll, s + 20);
            int writeSize = rawSize != 0 ? rawSize : virtSize;
            if (writeSize <= 0) continue;
            byte[] data = new byte[writeSize];
            Array.Copy(dll, rawPtr, data, 0, writeSize);
            Write(h, (IntPtr)((long)alloc + virtAddr), data);
        }

        long delta = (long)alloc - imageBase;
        if (delta != 0 && relocRva != 0) ApplyRelocs(h, alloc, dll, relocRva, delta, is64);
        if (importRva != 0) FixImports(h, alloc, dll, importRva, is64);

        IntPtr ep = (IntPtr)((long)alloc + entryRva);
        uint tid;
        IntPtr th = CreateRemoteThread(h, IntPtr.Zero, UIntPtr.Zero, ep, alloc, 0, out tid);
        if (th == IntPtr.Zero) return false;
        WaitForSingleObject(th, 15000);
        CloseHandle(th);
        return true;
    }

    static void ApplyRelocs(IntPtr h, IntPtr alloc, byte[] dll, int relocRva, long delta, bool is64)
    {
        int off = RvaToRaw(dll, relocRva);
        if (off < 0) return;
        while (true)
        {
            int pageRva = BitConverter.ToInt32(dll, off);
            int blockSize = BitConverter.ToInt32(dll, off + 4);
            if (blockSize == 0) break;
            int count = (blockSize - 8) / 2;
            for (int i = 0; i < count; i++)
            {
                int entry = BitConverter.ToUInt16(dll, off + 8 + i * 2);
                int type = entry >> 12;
                int ofs = entry & 0xFFF;
                if (type == 0) continue;
                IntPtr target = (IntPtr)((long)alloc + pageRva + ofs);
                UIntPtr r;
                if (type == 10)
                {
                    byte[] b = new byte[8];
                    if (ReadProcessMemory(h, target, b, (UIntPtr)8, out r))
                        Write(h, target, BitConverter.GetBytes(BitConverter.ToInt64(b, 0) + delta));
                }
                else if (type == 3)
                {
                    byte[] b = new byte[4];
                    if (ReadProcessMemory(h, target, b, (UIntPtr)4, out r))
                        Write(h, target, BitConverter.GetBytes(BitConverter.ToInt32(b, 0) + (int)delta));
                }
            }
            off += blockSize;
        }
    }

    static void FixImports(IntPtr h, IntPtr alloc, byte[] dll, int importRva, bool is64)
    {
        int off = RvaToRaw(dll, importRva);
        if (off < 0) return;
        int ptr = is64 ? 8 : 4;
        while (true)
        {
            int oft = BitConverter.ToInt32(dll, off);
            int nameRva = BitConverter.ToInt32(dll, off + 12);
            int ft = BitConverter.ToInt32(dll, off + 16);
            if (nameRva == 0 && oft == 0 && ft == 0) break;
            IntPtr hmod = LoadLibraryA(ReadCString(dll, RvaToRaw(dll, nameRva)));
            int tOff = RvaToRaw(dll, oft != 0 ? oft : ft);
            int i = 0;
            while (true)
            {
                long thunk = is64 ? BitConverter.ToInt64(dll, tOff + i * 8) : BitConverter.ToUInt32(dll, tOff + i * 4);
                if (thunk == 0) break;
                IntPtr fn;
                long flag = is64 ? unchecked((long)0x8000000000000000) : 0x80000000L;
                if ((thunk & flag) != 0)
                    fn = GetProcAddress(hmod, (IntPtr)(thunk & 0xFFFF));
                else
                {
                    int hintOff = RvaToRaw(dll, (int)(thunk & 0x7FFFFFFF));
                    fn = GetProcAddress(hmod, ReadCString(dll, hintOff + 2));
                }
                WritePtr(h, (IntPtr)((long)alloc + ft + i * ptr), (long)fn, is64);
                i++;
            }
            off += 20;
        }
    }

    static int RvaToRaw(byte[] dll, int rva)
    {
        int nt = BitConverter.ToInt32(dll, 0x3C);
        int opt = nt + 24;
        int numSections = BitConverter.ToInt16(dll, nt + 6);
        int sizeOfOpt = BitConverter.ToInt16(dll, nt + 20);
        int sizeOfHeaders = BitConverter.ToInt32(dll, opt + 60);
        int sectionsOff = opt + sizeOfOpt;
        if (rva < sizeOfHeaders) return rva;
        for (int i = 0; i < numSections; i++)
        {
            int s = sectionsOff + i * 40;
            int va = BitConverter.ToInt32(dll, s + 12);
            int vs = BitConverter.ToInt32(dll, s + 8);
            int rs = BitConverter.ToInt32(dll, s + 16);
            int rp = BitConverter.ToInt32(dll, s + 20);
            if (rva >= va && rva < va + Math.Max(vs, rs)) return rp + (rva - va);
        }
        return -1;
    }

    static string ReadCString(byte[] d, int off)
    {
        int e = off;
        while (e < d.Length && d[e] != 0) e++;
        return System.Text.Encoding.ASCII.GetString(d, off, e - off);
    }

    static void Write(IntPtr h, IntPtr addr, byte[] buf)
    {
        UIntPtr w;
        WriteProcessMemory(h, addr, buf, (UIntPtr)(uint)buf.Length, out w);
    }

    static void WritePtr(IntPtr h, IntPtr addr, long val, bool is64)
    {
        byte[] b = is64 ? BitConverter.GetBytes(val) : BitConverter.GetBytes((uint)val);
        Write(h, addr, b);
    }
}
'@

Add-Type -TypeDefinition $cs -Language CSharp

$wc = New-Object Net.WebClient
$dll = $wc.DownloadData($dllUrl)

# config stays on cloud; client.dll must fetch $cfgUrl itself at load.
try { $null = $wc.DownloadData($cfgUrl) } catch { }

$proc = Get-Process javaw -ErrorAction SilentlyContinue |
        Where-Object { $_.MainWindowTitle -match 'Minecraft' } | Select-Object -First 1
if (-not $proc) { $proc = Get-Process javaw -ErrorAction SilentlyContinue | Select-Object -First 1 }
if (-not $proc) { exit 1 }

[void][ManualMapper]::Inject($proc.Id, $dll)
