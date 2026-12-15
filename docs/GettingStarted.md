# Getting Started

If you just want to install eBPF for Windows on a machine to experiment with,
jump down to [Installing eBPF for Windows](#installing-ebpf-for-windows).

If you just want to compile, but not run, eBPF programs and applications that interact with them,
jump down to [Using eBPF in development](#using-ebpf-in-development).

## Building eBPF for Windows

### Prerequisites

The following must be installed in order to build this project:

1. Git (e.g., [Git for Windows 64-bit](https://git-scm.com/download/win))
1. **Visual Studio 2026** - one of the following editions should be installed:

   - [Download Visual Studio Community 2026](https://visualstudio.microsoft.com/thank-you-downloading-visual-studio/?sku=Community&rel=18) (free)
   - [Download Visual Studio Professional 2026](https://visualstudio.microsoft.com/thank-you-downloading-visual-studio/?sku=Professional&rel=18)
   - [Download Visual Studio Enterprise 2026](https://visualstudio.microsoft.com/thank-you-downloading-visual-studio/?sku=Enterprise&rel=18)

   >**Note**: **Visual Studio 2022** (v17.4.2 or later) is also still supported, and is validated by a
    dedicated CI build. The project selects the platform toolset and Windows Driver Kit version from the
    Visual Studio version you build with: VS 2026 uses toolset `v145` with WDK `10.0.28000`, and VS 2022
    uses toolset `v143` with WDK `10.0.26100`. See [wdk.props](../wdk.props). Support for VS 2022 will be
    removed in a future release.

Visual Studio will [prompt you to install](https://learn.microsoft.com/en-us/visualstudio/install/import-export-installation-configurations?view=vs-2019#use-a-configuration-file-to-automatically-install-missing-components) the necessary Visual Studio components when opening the main solution file for the
first time.
1. Install [Clang for Windows 64-bit](https://github.com/llvm/llvm-project/releases/download/llvmorg-18.1.8/LLVM-18.1.8-win64.exe) (version **18.1.8**). The latest version of clang that ships with the Visual Studio installer does not support `bpf` as a target.
1. CMake **4.2 or later** is required when building with Visual Studio 2026, as earlier versions do not support the `Visual Studio 18 2026` generator.
1. Install the [NuGet CLI](https://learn.microsoft.com/en-us/nuget/install-nuget-client-tools) (`nuget.exe`), for example with `winget install Microsoft.NuGet`.
1. Install [PowerShell 7](https://learn.microsoft.com/en-us/powershell/scripting/install/installing-powershell-on-windows), for example with `winget install Microsoft.PowerShell`. The build uses `pwsh.exe`.

You should add the paths to `git.exe`, `cmake.exe`, `nuget.exe` and `pwsh.exe` to the Windows PATH environment variable after the software packages
above have been installed. Restart the shell after updating PATH.

**Alternative install steps to install Visual Studio and the required dependencies (for *basic* Visual Studio Community edition):**

1. Launch an administrative PowerShell session.
1. Install [Chocolatey Package Manager for Windows](https://chocolatey.org/install) by running the following commands in the PowerShell session:

   ```ps
   Set-ExecutionPolicy Bypass -Scope Process -Force; [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072; iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))
   ```

1. Run the following command to automatically set up the dev environment:

   ```ps
   Invoke-WebRequest 'https://raw.githubusercontent.com/microsoft/ebpf-for-windows/main/scripts/Setup-DevEnv.ps1' -OutFile $env:TEMP\Setup-DeveEnv.ps1
   if ((get-filehash -Algorithm SHA256 $env:TEMP\Setup-DeveEnv.ps1).Hash -eq '6384A8BA507B8C1FB48AAE8BA298C7A79E3927BC92B3BFAB47552371208D8AEB') { &"$env:TEMP\Setup-DeveEnv.ps1" }
   ```

   This installs Visual Studio 2026 by default. Install PowerShell 7 separately as described above.
   To set up a Visual Studio 2022 environment instead, pass `-VisualStudioVersion 2022`:

   ```ps
   &"$env:TEMP\Setup-DeveEnv.ps1" -VisualStudioVersion 2022
   ```

   >**Note**: the hash above must match the current contents of
    [`scripts/Setup-DevEnv.ps1`](../scripts/Setup-DevEnv.ps1); if the script is changed, update this hash in
    the same pull request, otherwise the snippet silently does nothing.

   >**Note**: the WDK for Windows 11 is [not currently available on Chocolatey](https://community.chocolatey.org/packages?q=windowsdriverkit),
    please install manually with the link in the [Prerequisites](#prerequisites) section above.

### How to clone and build the project using Visual Studio

This section outlines the steps to build, prepare and build the eBPF-For-Windows project.

#### Cloning the project

Clone the eBPF for Windows projects and its submodules by running:

   ```cmd
   git clone --recurse-submodules https://github.com/microsoft/ebpf-for-windows.git
   ```

>Note: by default this will clone the project under the `ebpf-for-windows` directory.

#### Exclusion of PE parse directory from Windows Defender Antivirus

PE parse directory includes some malformed PE images as a part of the test suite for PE image parser and Windows Defender flags these files as viruses. Please note that similar exclusions have to be done for other Antivirus products as needed. The following steps are needed to exempt PE directory from Windows Defender Antivirus:

1. Select *Start*, then open *Settings*. Under *Privacy & Security*, select *Virus & threat protection*.
1. Under *Virus & threat protection* settings, select *Manage settings*, and then under *Exclusions*, select *Add or remove exclusions*.
1. Select *Add an exclusion*, and then select from files, folders, file types, or processes. Choose the following directory ```ebpf-for-windows/external/pe-parse``` to exclude the folder and subfolders to get flagged by the antivirus.

#### Prepare for first build

The following steps need to be executed *once* before the first build on a new clone:

1. Launch a `Developer PowerShell for VS 2026` session (or `Developer PowerShell for VS 2022` if building with Visual Studio 2022).
1. Change directory to where the project is cloned (e.g. "`cd ebpf-for-windows`").
1. Run the following script:

   ```ps
   .\scripts\initialize_ebpf_repo.ps1
   ```

      >**Note**: On a machine with multiple Visual Studio versions installed (e.g. VS 2022 and VS 2026), pass `-VisualStudioVersion 2022` (or `2026`) so the CMake generator, platform toolset, and NuGet restore all match the Visual Studio version you build with. Without it, the latest installed Visual Studio is used.

      >**Note**: On a machine with no compatible system LLVM, use the opt-in initializer switch
      >below to install the pinned Public compiler, resource headers, and formatter under the ignored
      >repository-local `llvm` directory:
      >
      >```powershell
      >.\scripts\initialize_ebpf_repo.ps1 -InstallPublicClang
      >```

      >**Note**: PackageReference dependencies, including the WDK and EverParse, are restored to NuGet's configured global packages folder (the user-level cache by default) and can be shared by clones and worktrees. The legacy WiX `packages.config` dependency is an exception and is restored to this clone's repository-local `packages` directory. Re-run initialization with the matching `-Architecture` and `-VisualStudioVersion` when switching target architecture or Visual Studio version. Older worktrees may retain unused `packages\Microsoft.Windows.*` or `packages\EverParse.*` directories from previous initialization runs; those specific directories can be removed when no build is running.

> TIP: In case you need to "reset" the repo, without re-cloning it, you can just delete all the folders under the `\external` directory (but keep the files), and then re-run the above script.

#### Building using Developer Command Prompt for VS

1. Launch `Developer Command Prompt for VS 2026` (or `Developer Command Prompt for VS 2022` if building with Visual Studio 2022).
1. Change directory to where the project is cloned (e.g. `cd ebpf-for-windows`), and run the following command:

   ```cmd
   msbuild /m /p:Configuration=Debug /p:Platform=x64 ebpf-for-windows.sln
   ```

##### Setting compile time options when building from Developer Command Prompt

To build with the specific compile time options for disabling JIT compiler and/or the Interpreter, append "`/p:<option>=True`". Available options are:

1. `DisableJIT` - Compile eBPF's *execution context* without support for eBPF JIT compiler.
1. `DisableInterpreter` - Compile eBPF's *execution context* without support for eBPF interpreter.

Both options are set when compiling with the "NativeOnlyDebug" or "NativeOnlyRelease" configurations.

#### Building using Visual Studio IDE

1. Open the `ebpf-for-windows.sln` solution.
1. Switch the configuration to "`Debug`|`x64`".  To build with the JIT and Interpreter disabled, switch the configuration to "`NativeOnlyDebug`|`x64`" instead.
1. Rebuild the solution.

##### Setting compile time options when building from Visual Studio IDE

To build with the specific compile time options for disabling JIT compiler and/or the interpreter:

1. Select the project to modify from the Solution Explorer.
1. Navigate to "`C/C++`" -> "`Preprocessor`" -> "`Preprocessor Definitions`"
1. Click the "`V`" combobox arrow and then "`Edit`" for adding the option(s) to the list of preprocessor options. Available options are:

   *  `CONFIG_BPF_JIT_DISABLED` - Compile eBPF's *execution context* without support for the eBPF JIT compiler.
   *  `CONFIG_BPF_INTERPRETER_DISABLED` - Compile eBPF's *execution context* without support for the eBPF interpreter.

      >*Note for Linux users*: this option is similar to the `CONFIG_BPF_JIT_ALWAYS_ON` which, as documented
[here](https://googleprojectzero.blogspot.com/2018/01/reading-privileged-memory-with-side.html), is used to disable support for the interpreter.

>Note: do the above steps for the following projects within the `ebpf-for-windows.sln` solution:
>- `api_test`
>- `execution_context_kernel`
>- `sample_ext_app`

This will build the following binaries:

- `ebpfcore.sys`: The kernel-mode execution context in which eBPF programs run.
- `netebpfext.sys`: The kernel-mode extension for WFP hooks.
- `ebpfapi.dll`: A user-mode shared library exposing APIs for apps to call to perform operations such as
               loading eBPF programs.
- `ebpfnetsh.dll`: A plugin for the Windows netsh.exe command line tool that provides eBPF command line
                 utility functionality.
- `ebpfsvc.exe`: A user-mode service that loads an eBPF program in the execution context. It can also verify,
                 and JIT-compile eBPF byte code.
- `unit_tests.exe`: A collection of tests using the Catch framework.  These tests are also run as part
                  of the Github CI/CD so should always pass.
- `api_test.exe`: A collection of tests that exercises eBPF user mode APIs. This requires EbpfSvc service to be running,
                and EbpfCore and NetEbpfExt drivers to be loaded.
- `sample_ebpf_ext.sys`: A sample eBPF extension driver that implements a test hook (for a test program type) and test helper functions.
- `sample_ext_app.exe`: A sample application for testing the sample extension driver.
- `socket_tests.exe`: Application for testing the eBPF extension that implements the BPF_CGROUP_SOCK_ADDR program type and related attach types for both outbound connections (connect) and inbound connections (recv_accept).

and a few binaries just used for demo'ing eBPF functionality, as in the demo walkthrough discussed below:

- `dnsflood.exe`: A utility to send 0-byte DNS packets, to illustrate a case that the sample walkthrough uses eBPF to defend against.
- `port_leak.exe`: A "buggy" utility to illustrate the effect of an app that leaks ports.
- `port_quota.exe`: A sample utility to illustrate using eBPF to manage port quotas to defend against `port_leak.exe` and similar "buggy" apps.

## Installing eBPF for Windows

Windows requires that one of the following criteria be met prior to loading a driver:

1. Driver is signed using a certificate that chains up to the Microsoft code signing root (aka a production signed driver).
1. The OS is booted with a kernel debugger attached.
1. The OS is running in [test-signing mode](https://docs.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option) (see also [VM Installation Instructions](vm-setup.md)),
 the [driver is test signed](https://docs.microsoft.com/en-us/windows-hardware/drivers/install/test-signing-a-driver-through-an-embedded-signature)
  and the [test certificate is installed](https://docs.microsoft.com/en-us/windows-hardware/drivers/install/installing-test-certificates).

Since the eBPF for Windows binaries are not yet signed by Microsoft, they will only work on a machine with
a kernel debugger (KD) attached and running, or test signing is enabled. (It is expected that official
releases of eBPF for Windows will eventually be production signed at some point in the future after
security hardening is completed.)

For basic testing, the simplest way to install eBPF for Windows is into a Windows VM with test signing enabled.
Follow the [VM Installation Instructions](vm-setup.md) and [eBPF Installation Instructions](InstallEbpf.md) to do so.

## Using eBPF for Windows

If you're not already familiar with eBPF, or want a detailed walkthrough, see our [eBPF tutorial](tutorial.md).

For API documentation, see <https://microsoft.github.io/ebpf-for-windows/>

### Execution modes: native (preferred) and JIT (alternative)

eBPF for Windows supports two execution modes for eBPF programs:

**Native mode (preferred):** eBPF programs are ahead-of-time compiled to native machine code and packaged as Windows kernel drivers (`.sys` files). This is the **recommended deployment mode**, especially for production and security-sensitive environments, as it:
- Works on systems with [Hypervisor-protected Code Integrity (HVCI)](https://docs.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement) enabled
- Provides better performance by eliminating JIT compilation overhead at runtime
- Enables code signing and integrity verification through standard Windows driver signing mechanisms

**JIT mode (alternative):** eBPF programs remain in bytecode form (ELF `.o` files) and are Just-In-Time compiled at load time using the `netsh ebpf` commands. This mode is useful for:
- Rapid development and iteration during the development cycle
- Quick testing and experimentation
- Systems where HVCI is not enabled

For detailed information on native code generation, see [Native Code Generation](NativeCodeGeneration.md).

### Native mode workflow

This section describes the steps to compile, convert, and load an eBPF program using native mode.

#### Prerequisites

Before using native mode, ensure you have:

1. Windows with one of the following:
   - [Test signing enabled](https://docs.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option) (see [VM Installation Instructions](vm-setup.md))
   - A kernel debugger (KD) attached and running
   - Production-signed drivers (for production deployments)

2. [Clang for Windows 64-bit](https://github.com/llvm/llvm-project/releases/download/llvmorg-18.1.8/LLVM-18.1.8-win64.exe) (version **18.1.8**) installed

3. eBPF for Windows built from source or installed via the MSI

#### Step 1: Compile eBPF C to ELF

First, navigate to your build output directory (e.g., `x64\Release\`) where `Convert-BpfToNative.ps1` is located. Then compile your eBPF program from C to an ELF object file:

```cmd
cd x64\Release
clang -target bpf -O2 -g -Werror -c ..\..\path\to\program.c -o program.o
```

Replace `..\..\path\to\program.c` with the relative path to your eBPF source file. The `-g` flag includes debug information, which is useful for troubleshooting.

> **Note:** The `.o` file must be in the same directory as `Convert-BpfToNative.ps1` (the build output directory) for the conversion script to work.

#### Step 2: Convert ELF to native `.sys` driver

eBPF for Windows provides the `Convert-BpfToNative.ps1` script to convert the ELF bytecode to a native Windows kernel driver. This script handles the complete pipeline: verification, C code generation, compilation, linking, and signing.

From a Developer Command Prompt for VS 2022, in the same build output directory, run:

```powershell
powershell .\Convert-BpfToNative.ps1 -FileName program
```

This generates a native driver file `program.sys` in the same directory.

> **Note:** The `Convert-BpfToNative.ps1` script is generated in the build output directory (e.g., `x64\Release\`) after building eBPF for Windows. The script name should be provided without the `.o` extension. For more details on the native code generation pipeline, see [Native Code Generation](NativeCodeGeneration.md).

#### Step 3: Load the eBPF program

Load the eBPF program from the native driver using `netsh ebpf` or `bpftool`:

Using `netsh ebpf`:
```cmd
netsh ebpf add program program.sys
```

This command loads all programs from the native driver. The driver service is automatically created and managed by the eBPF framework.

To list loaded programs:
```cmd
netsh ebpf show programs
```

#### Step 4: Unload the program

To unload the program and remove the driver:

```cmd
netsh ebpf delete program <id>
```

Replace `<id>` with the program ID from `netsh ebpf show programs`. The driver service is automatically stopped and removed when the last program is unloaded.

#### Troubleshooting native mode

If the driver fails to load, common issues include:

- **Code integrity requirements not met:** Ensure test signing is enabled, KD is attached, or the driver is production-signed
- **Verification failure:** The eBPF program failed verification. Use `netsh ebpf show verification program.o section_name` to debug
- **Missing dependencies:** Ensure `ebpfcore.sys` and `netebpfext.sys` are loaded before loading your eBPF program driver

For more troubleshooting guidance, see the [Troubleshooting Guide](TroubleshootingGuide.md).

### Port leak and bind observability demo

This section shows how to use eBPF for Windows in a demo that lets us control a UDP port leak by attaching an eBPF
 program to the socket `bind()` call via the `EBPF_ATTACH_TYPE_BIND` hook.

#### Prep

1. Build the solution with the Release configuration. (Debug will also work for the usermode components.)
1. Install eBPF on the test machine; see [Installing eBPF for Windows](#installing-ebpf-for-windows), using [Method 2](InstallEbpf.md#method-2-install-files-you-built-yourself)

> [!NOTE]
> If Method 2 will not work for your environment for whatever reason (you aren't using a local Hyper-V VM, for instance),
> manually copy over the contents of the build folder, then proceed with the instructions above from the target VM. If the
> script is unavailable, install the MSI that you copied over on the VM, then run `ebpfSvc.exe install` to register
> the usermode service, which is required for `port_quota.exe` to work.

#### Demo

1. At a command prompt running as Administrator, run `port_quota.exe load` to load the port quota eBPF program attached to the bind hook.
1. Set a limit to a threshold number of ports you want to permit an application to bind to by doing `port_quota.exe limit 5000`
1. Run `port_leak.exe` in another command prompt. This will just leak UDP ports. Observe the output that bind starts to fail after this
 app binds 5000 ports.
1. Running `port_quota.exe stats` will dump how many ports are taken up by an application. Under the covers,
 the eBPF program communicates this information up to the user mode application via an eBPF map.

### DNS flood attack demo

This section shows how to use eBPF for Windows in a demo that defends against a 0-byte UDP attack on a DNS server.

#### Prep

Set up 2 VMs, which we will refer to as the "attacker" machine and the "defender" machine.

On a defender machine with [eBPF installed](#installing-ebpf-for-windows), do the following:

1. Install and set up a DNS server.
1. Make sure that either test signing was enabled as discussed in
   [Installing eBPF for Windows](#installing-ebpf-for-windows), or the kernel debugger (KD) is attached and running.
1. Install [clang](https://github.com/llvm/llvm-project/releases/download/llvmorg-18.1.8/LLVM-18.1.8-win64.exe)
   if not already installed on the defender machine.
1. Copy `droppacket.c` and `ebpf.h` from the `tests\sample` directory to a folder (such as `c:\test`).
1. If using native mode, ensure you have built eBPF for Windows so that `Convert-BpfToNative.ps1` is available in your build output directory.

On the attacker machine, do the following:

1. Copy `DnsFlood.exe` to attacker machine

#### Demo using native mode (preferred)

##### On the attacker machine

1. Run ```for /L %i in (1,1,4) do start /min DnsFlood <ip of defender>```

##### On the defender machine

1. Start performance monitor and add UDPv4 Datagrams/sec
1. Show that 200K packets per second are being received
1. Show & explain code of `droppacket.c`
1. Compile `droppacket.c` to ELF bytecode:

   ```cmd
   clang -target bpf -O2 -g -Werror -c droppacket.c -o droppacket.o
   ```

1. Copy the `.o` file to your build output directory (e.g., `c:\your\path\x64\Release\`) where `Convert-BpfToNative.ps1` is located.

1. Convert to native driver using the conversion script:

   ```powershell
   cd c:\your\path\x64\Release
   powershell .\Convert-BpfToNative.ps1 -FileName droppacket
   ```

   This generates `droppacket.sys` in the same directory.

1. Load the eBPF program from the native driver:

   ```cmd
   netsh ebpf add program droppacket.sys
   ```

   The driver service is automatically created and managed by the eBPF framework.

1. Show UDP datagrams received drop to under 10 per second
1. Unload the program:

   ```cmd
   netsh ebpf show programs
   netsh ebpf delete program <id>
   ```

   Replace `<id>` with the program ID from the show command.

1. Show UDP datagrams received go back up to ~200K per second

#### Alternative: Demo using JIT mode

The JIT mode workflow is useful for rapid development and testing. This mode uses `netsh ebpf` commands to load eBPF programs directly from ELF bytecode.

> **Note:** This mode demonstrates verifier-centric debugging and is convenient for development, but native mode is preferred for production deployments.

##### On the defender machine

1. Follow steps 1-4 from the native mode demo above (performance monitor, show packet rate, explain code, compile to ELF)

1. Show eBPF byte code for `droppacket.o`:

   ```cmd
   netsh ebpf show disassembly droppacket.o xdp_test
   ```

1. Show that the verifier checks the code:

   ```cmd
   netsh ebpf show verification droppacket.o xdp_test
   ```

1. Launch netsh `netsh`
1. Switch to ebpf context `ebpf`
1. Load eBPF program, and note the ID:

   ```cmd
   add program droppacket.o xdp_test
   ```

1. Show UDP datagrams received drop to under 10 per second
1. Unload program:

   ```bash
   delete program <id>     #Note: where `<id>` is the ID noted above.
   ```

1. Show UDP datagrams received go back up to ~200K per second
1. Modify `droppacket.c` to be unsafe - **Comment out line 20 & 21**
1. Compile `droppacket.c`:

   ```cmd
   clang -target bpf -O2 -g -Werror -c droppacket.c -o droppacket.o
   ```

1. Show that the verifier rejects the code:

   ```cmd
   netsh ebpf show verification droppacket.o xdp_test
   ```

1. Show that loading the program fails:

   ```cmd
   netsh ebpf add program droppacket.o xdp_test
   ```

## Tests in Ebpf-For-Windows

The tests in Ebpf-For-Windows are written using the [Catch2](https://github.com/catchorg/Catch2) test framework.

### unit_tests.exe

This test uses a mocking layer to bind the user mode components to the kernel mode
components via a Mock IOCTL interface. The tests initialize the user mode and kernel
mode components, load an eBPF program from an ELF file, and then run the eBPF program
by having the mocked extensions emit events.

### api_test.exe

This test exercises various eBPF user mode eBPF APIs, including those to load programs,
enumerate maps and programs etc. This test requires the eBPF user mode service (EbpfSvc), and the
kernel execution context (`EbpfCore.sys`) and the Network Extension (`NetEbpfExt.sys`) to be running.
There is a group of tests in this suite with tag "*regression-tests*". These tests are used to ensure
any release of the eBPF framework is backwards compatible, so that a program from
a previous release can run against the latest release. If this test suite is run manually, then the corresponding
test from the previous release would need to be copied locally on the test machine. Alternatively `~[regression_tests]`
can be specified in the command-line to skip these tests.

### sample_ext_app.exe

This is a test application for the sample eBPF extension. This application loads a test eBPF program
and attaches it to the test hook implemented by the sample extension and validates if the eBPF program
executed as expected.

### Running the tests

1. Set the build output folder as the current working directory.
2. Invoke the appropriate exe.

The Catch2 exes have various command line options to control behavior. Default
behavior is to run all the tests and only print information about failing test
cases.

Other useful options include:

1. `-s` to list both passing and failing test cases
1. `-b` to break into the debugger on test failure
1. `-l` to list test cases
1. `Test_name` to run a single test

### socket_tests.exe

This application loads the `cgroup_sock_addr.o` eBPF program and attaches to hooks to handle various socket operations.
It tests authorizing both outbound connections (connect) and inbound connections (recv_accept) based on entries in policy maps passed to the program.

### Using tracing

eBPF for Windows uses ETW for tracing.  A trace can be captured in a file, or viewed in real-time.

### Capturing traces

To capture a trace in a file use the following commands:

1. Start tracing:

   ```cmd
   wpr.exe -start "%ProgramFiles%\ebpf-for-windows\ebpfforwindows.wprp" -filemode
   ```

   This will capture traces from eBPF execution context and the network eBPF extension drivers.
    >**Note**: The path `%ProgramFiles%\ebpf-for-windows` assumes you installed eBPF for Windows via the MSI file, using the default installation folder.
         If you installed it in another folder or via some other method, [ebpfforwindows.wprp](../scripts/ebpfforwindows.wprp) may be in some other location.
1. Run the scenario to be traced.
1. Stop tracing:

   ```cmd
   wpr.exe -stop ebpfforwindows.etl
   ```

1. Convert the traces to text format:

   ```cmd
   netsh trace convert ebpfforwindows.etl overwrite=yes
   ```

   or, to convert to CSV format, use:

   ```cmd
   netsh trace convert ebpfforwindows.etl ebpfforwindows.csv csv
   ```

### Viewing traces in real-time

To view traces in real-time, the `tracelog.exe` and `tracefmt.exe` commands from the WDK can be used.
If you are running eBPF for Windows in a VM, you can either install the full WDK in the VM (see the [Prerequisites](#prerequisites)
section above) or just copy the two executables into the VM.

To view all eBPF trace events that would be captured to a file, use the following commands:

1. Create a trace session with some name such as MyTrace:

   ```cmd
   tracelog -start MyTrace -guid "%ProgramFiles%\[eBPF for Windows install folder]ebpf-all.guid" -rt
   ```

1. View the session in real-time on stdout:

   ```cmd
   tracefmt -rt MyTrace -displayonly -jsonMeta 0
   ```

   This will continue until you break out of the executable with Ctrl-C.
1. Close the trace session:

   ```cmd
   tracelog -stop MyTrace
   ```

Often when tracing eBPF programs, it is useful to only view output generated by the
 [bpf_printk](https://microsoft.github.io/ebpf-for-windows/bpf__helper__defs_8h.html#aae337e68db96b4b9470f8c519386cbec) helper.
To do so, use `ebpf-printk.guid` instead of `ebpf-all.guid` when creating a trace session. That is:

1. Create a trace session with some name such as MyTrace:

   ```cmd
   tracelog -start MyTrace -guid "%ProgramFiles%\[eBPF for Windows install folder]\ebpf-printk.guid" -rt
   ```

1. View the session in real-time on stdout:

   ```cmd
   tracefmt -rt MyTrace -displayonly -jsonMeta 0
   ```

   This will continue until you break out of the executable with Ctrl-C.

1. Close the trace session:

   ```cmd
   tracelog -stop MyTrace
   ```

This will display lines like the following for `bpf_printk("Hello, world");`:

```
[3]1760.1910::03/10/2022-13:56:14.226 [EbpfForWindowsProvider]{"Message":"Hello, world"}
```

where `[3]` is the CPU ID, `1760` is the Process ID in hex, and `1910` is the Thread ID in hex.

If you want the prefix to look closer to Linux output, set the following
 [environment variable](https://docs.microsoft.com/en-us/windows-hardware/drivers/devtest/trace-message-prefix):

```
set TRACE_FORMAT_PREFIX=%8!u! [%9!03d!] %4!s!:
```

This will result in lines like:

```
5984 [003] 03/10/2022-13:56:14.226:{"Message":"Hello, world"}
```

where `5984` is the Process ID in decimal, and `003` is the CPU ID.

To view all trace events from the network eBPF extension (`netebpfext.sys`), use the following commands:

1. Create a trace session with some name such as MyTrace:

   ```cmd
   tracelog -start MyTrace -guid net-ebpf-ext.guid -rt
   ```

1. View the session in real-time on stdout:

   ```cmd
   tracefmt -rt NetEbpfExtTrace -displayonly -jsonMeta 0
   ```

   This will continue until you break out of the executable with Ctrl-C.
1. Close the trace session:

   ```cmd
   tracelog -stop NetEbpfExtTrace
   ```

## Using eBPF in Development

If you are developing eBPF programs and applications that interact with them,
your Visual Studio development will need to reference the eBPF for Windows project as follows.

If using Visual Studio as your IDE, your project can add a reference to the
[eBPF-for-Windows](https://www.nuget.org/packages/eBPF-for-Windows) nuget package.
(You can also manually download the nuget package from the
[latest release](https://github.com/microsoft/ebpf-for-windows/releases).)

If you [installed eBPF for Windows via the MSI](InstallEbpf.md)
and checked the Development checkbox, installation was completed for you.
Otherwise, after installing the nuget package, as a one-time operation, you will
currently need to run the `export_program_info.exe` tool to complete the install. This
tool can be found in your project's `packages\eBPF-for-Windows\build\native\bin` directory.

If you are using WinDbg to work on the EbpfCore or the NetEbpfExt drivers, you may find the WinDbg command ```.kdfiles``` to be useful. This
command allows the replacement of a driver binary on the target machine with another binary from the machine WinDbg is running
on (typically the development machine) at driver load time.

This eliminates the need for repeated manual copy of the modified driver binary and saves considerable time during the
development cycle.  See the [Windows Hardware Developer documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/-kdfiles--set-driver-replacement-map-) for more details.

## eBPF external extensions
Extensions that integrate with eBPF for Windows:
- XDP extension: [xdp-for-windows](https://github.com/microsoft/xdp-for-windows)
- ntosebpfext extension: [ntosebpfext](https://github.com/microsoft/ntosebpfext)
- Network event extension: [neteventebpfext](https://github.com/microsoft/ntosebpfext/blob/main/docs/neteventebpfext.md)
