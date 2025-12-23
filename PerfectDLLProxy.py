import pefile
import os
import argparse
from pathlib import Path

def handlingArgs():
    parser = argparse.ArgumentParser(prog=f"PerfectDLLProxy", description=f"Generate Proxy DLL")
    parser.add_argument("dll", help=f"DLL file for generating proxy")
    parser.add_argument("-f", "--force-ordinals", dest="force_ordinals", action="store_true", help=f"Force matching ordinals")

    args = parser.parse_args()
    dll = args.dll
    fOrdinals = args.force_ordinals

    return dll, fOrdinals
def main():
    dll, fOrdinals = handlingArgs()
    
    # Verify DLL file path
    dllPath = Path(dll)
    dllName = dllPath.name
    basename = dllPath.stem
    outputFile = basename + ".cpp"
    
    if not dllPath.is_file():
        raise argparse.ArgumentTypeError(f"File not found: {path}")
        
    pe = pefile.PE(dllPath)
    commands = []
    
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        ordinal = exp.ordinal
        if exp.name is None:
            command = f"__proxy{ordinal}=\" DLLPATH \".#{ordinal},@{ordinal},NONAME"
        else:
            name=exp.name.decode()
            command = f"{name}=\" DLLPATH \".{name}"
            
            # The first underscore is removed by the linker
            if name.startswith("_"):
                command = f"_{command}"

            # Special case for COM exports
            if name in {
                "DllCanUnloadNow",
                "DllGetClassObject",
                "DllInstall",
                "DllRegisterServer",
                "DllUnregisterServer",
                }:
                command += ",PRIVATE"
            elif fOrdinals:
                command += f",@{ordinal}"

        commands.append(command)

    with open(outputFile, 'w' )as fp :
        fp.write(f"#include \"pch.h\"\n")
        fp.write(f"#include <Windows.h>\n\n")
        fp.write(f"#ifdef _WIN64\n")
        fp.write(f"#define DLLPATH \"\\\\.\\GLOBALROOT\\SystemRoot\\System32\\{dllName}\"\n")
        fp.write(f"#else\n")
        fp.write(f"#define DLLPATH \"\\\\.\\GLOBALROOT\\SystemRoot\\SysWOW64\\{dllName}\"\n")
        fp.write(f"#endif\n\n")

        for command in commands:
            fp.write(f"#pragma comment(linker, \"/EXPORT:{command}\")\n")

        fp.write("""
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    switch (fdwReason)
    {
        case DLL_PROCESS_ATTACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
        case DLL_PROCESS_DETACH:
            break;
    }
    return TRUE;
}
""")

if __name__ == '__main__':
    main()
