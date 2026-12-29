# The whole C# and .NET surface

Every keyword and language feature of C# up to version 15, every public namespace of .NET Framework 2.0 to 4.8.1, .NET Core 2.1 to .NET 11, ASP.NET Core and Windows Desktop, MVC 5 and Web API 2, the packages of web, plant and device programs, and the build files, with what can go wrong and what to test. The scanner's patterns are in `checks.md`. This page is the scope: for everything the code uses that takes outside data, moves an output or owns something, compare the code with the "What to test" column.

The names of all 20,797 public types stand in `public-types.txt`, by namespace, with a note where a type exists only in .NET Framework or only in .NET Core and later. `python3 scripts/surface.py --self-check` compares both files with the .NET versions on your computer and names anything that is not listed.

Read `X.*` as the namespace X and everything below it. The longest name that fits counts.

## Keywords

| Element | Risk | What to test |
|---|---|---|
| `class`, `interface`, `namespace`, `partial` | Class that anybody can derive from; part of a partial class that nobody looked at; base constructor that calls a virtual method | Create the subclass and see which method runs in the base constructor; read all parts |
| `struct`, `readonly`, `ref`, `scoped` | Copy is changed and the original stays; default(T) skips every rule of the constructor; reference that outlives its memory | Change through a property; default(T) and an array of the struct |
| `record`, `with`, `init`, `required` | with skips the checks of the constructor; list inside a record is shared; init can be set by a deserializer | Copy with a wrong value; change the list after the copy |
| `enum` | Any number can be in it; Flags value of 0 or a sum | (Mode)99 from a message or a file |
| `abstract`, `sealed`, `virtual`, `override`, `new` | Method that hides instead of replacing; a new method in the base with the same name | Call through the base type |
| `public`, `protected`, `private`, `internal`, `file` | Internal parts open to a friend assembly without a key; public field | InternalsVisibleTo without a public key; list what is public |
| `static`, `const` | One value for all users, circuits and requests; const copied into other DLLs at compile time | Two users at the same time; replace only one DLL |
| `using`, `extern`, `alias`, `global` | Resource kept until the end of the method; name taken from another namespace | Time a file or port stays open; global usings of the project |
| `this`, `base`, `typeof`, `nameof`, `is`, `as` | as gives null and nobody looks; type compared by its name | Object of another type |
| `object`, `dynamic`, `var` | Checked only when it runs; type nobody sees, such as int instead of long | Wrong type in; read the real type |
| `bool`, `byte`, `sbyte`, `short`, `ushort`, `int`, `uint`, `long`, `ulong`, `nint`, `nuint`, `char` | Overflow without an error; byte turned into sbyte; a size that is 4 or 8 bytes | Smallest, largest, one beyond, negative and zero; x86, x64 and ARM |
| `float`, `double`, `decimal` | NaN and infinity pass every comparison as false; lost digits; decimal throws where double does not | NaN, infinity, 0.1 added ten times, very large and very small |
| `string` | null, empty, culture, characters of two units, immutable copies of secrets | null, "", a line break, Turkish culture, an emoji |
| `void`, `return`, `yield` | Result thrown away; checks of an iterator run only when somebody takes the first value | Call without using the result; iterator with a wrong argument |
| `if`, `else`, `for`, `foreach`, `in`, `while`, `do`, `break`, `continue`, `goto` | Loop that never ends; list changed inside its own loop; empty branch | Zero, one and the largest number of rounds; every branch |
| `switch`, `case`, `default`, `when`, `and`, `or`, `not` | Value that no case handles; x is not 1 or 2 means something else than it reads | A value outside of the list, null, and a new enum value |
| `try`, `catch`, `finally`, `throw` | Error swallowed; throw ex loses the place; filter with side effects; output left on | Throw at each call and look at outputs, locks, files and the answer to the user |
| `lock`, `volatile` | lock on this, a type or a string; two steps that are not one; deadlock | Several threads at once, in both orders |
| `async`, `await` | async void ends the program; blocked screen or request; context that is gone; task that nobody awaits | Exception after the first await; .Result on the screen thread; closed window |
| `checked`, `unchecked` | Overflow is silent by default; checked does not reach into called methods | Largest value plus one in both settings of the project |
| `unsafe`, `fixed`, `stackalloc`, `sizeof`, `managed`, `unmanaged` | No limits are checked; stack ends; pointer outlives the pinned object | Index one beyond; size from outside; collect garbage while native code works |
| `delegate`, `event`, `add`, `remove`, `operator`, `implicit`, `explicit` | Handler that is never removed; one failing handler stops the others; conversion that loses data without a cast | Memory after closing the window; exception in the first handler |
| `get`, `set`, `field`, `value`, `params`, `out` | Property that does work or throws; setter without a limit; array shared with the caller | Call twice; value beyond the limit |
| `where`, `notnull`, `allows` | Rule of a generic type that reflection does not hold | Type made by reflection |
| `null`, `true`, `false` | Missing value used | Every reference from a file, a dictionary, a database, a request or a device |
| `from`, `select`, `group`, `into`, `orderby`, `join`, `let`, `on`, `equals`, `by`, `ascending`, `descending` | Query runs again each time it is read, and later than it looks; whole table read into memory | Change the source between two reads; count the queries at the database |
| `extension`, `union`, `closed`, `safe` | Method that wins over the one you meant. extension came with C# 14; union, closed and safe with C# 15 | Read which method is really called; build with the version of the product |
| `assembly`, `module`, `type`, `method`, `param`, `property`, `typevar` | Target of an attribute; a rule on the wrong target does nothing | Whether the rule works, such as [field: NonSerialized] |
| `#if`, `#elif`, `#define`, `#undef`, `#pragma`, `#nullable`, `#line`, `#error`, `#warning`, `#region` | Code that the test never built; warning switched off for the rest of the file | Build with the symbols of the product; list every pragma |
| `__arglist`, `__makeref`, `__reftype`, `__refvalue` | Hidden words without any check of types | Whether they are needed at all |

## Language features

| Element | Risk | What to test |
|---|---|---|
| `nullable reference types` | Only warnings, and ! turns them off; data from outside does not keep to them | null in each field of a JSON text or a database row |
| `generics` | One static field for each type; boxed values | Two types at once |
| `attributes` | Rule that works only when somebody reads it: Authorize, Range, Serializable, Obsolete | Call the method past the framework |
| `lambda`, `local functions`, `delegates` | Loop variable or object captured longer than it lives; field of a request in a background task | Run later, after the loop or the request has ended |
| `top-level statements`, `global usings`, `implicit usings`, `file-scoped namespaces` | Names that no line of the file shows | Settings of the project |
| `string interpolation`, `raw strings`, `verbatim strings`, `interpolated string handlers` | Statement, command, path or page built from text | The character that ends the quoted part |
| `pattern matching`, `list patterns`, `switch expressions` | Value without a case throws SwitchExpressionException | null, an unknown enum value, an empty list |
| `tuples`, `deconstruction`, `discards` | Values of the same type in the wrong order; error that is thrown away with _ | Different values in each place |
| `iterators`, `async streams` | Work and checks start late; resources stay open when the reader stops | Stop after the first value; exception in the middle |
| `LINQ` | Deferred, repeated, wrong order after a parallel query, First on nothing | Empty source; source that changes; AsParallel |
| `spans`, `ref struct`, `inline arrays`, `collection expressions` | Memory from a pool that is used again; stackalloc in a loop | Return to the pool and then read; long input |
| `finalizers`, `IDisposable`, `IAsyncDisposable` | Runs late, never or on another thread; Dispose twice; await using left out | Close twice; end the process hard; look at open files |
| `static constructors`, `module initializers`, `field initializers` | Exception makes the class unusable until the next start; runs at a time nobody expects; order of files | Exception in it; two threads at the first use |
| `operators`, `user-defined conversions` | == changed for some types only; null | null on each side; compare through object |
| `expression trees`, `dynamic code` | Code made from text or data | Name of a member from outside |
| `conditional compilation`, `partial methods`, `source generators`, `interceptors` | The product holds other code than the one that was tested | Build and read each set of symbols; read the generated files |
| `unsafe code`, `function pointers`, `UnmanagedCallersOnly` | Everything C can do wrong | Hand it to the C or C++ skill as well |
| `primary constructors` | Parameter stays as a field that can change | Change the object after making it |
| `default interface methods`, `static abstract members` | Body that the class does not know about | Class without its own body |
| `caller information`, `checked operators`, `unsigned right shift` | Paths of the build computer in the product; other result for negative numbers | Search the DLL for paths; negative values |

## Types that need care

| Type | Risk | What to test |
|---|---|---|
| `System.Activator`, `System.Type`, `System.Delegate` | Makes an object of a type that text names | Name of a type nobody expects |
| `System.AppDomain`, `System.AppContext`, `System.Runtime.Loader.AssemblyLoadContext` | Loads code; a domain protects nothing; switches bring old behavior back | DLL in another folder; list the switches of the product |
| `System.Array`, `System.Buffer`, `System.ArraySegment`, `System.Span`, `System.Memory` | Wrong length or overlap; BlockCopy counts bytes | Length 0, one beyond, overlapping ranges |
| `System.BitConverter`, `System.Buffers.Binary.BinaryPrimitives` | Byte order of the computer; data too short | Known bytes of the device manual; one byte less |
| `System.Console`, `System.Environment` | Program name and arguments in lists of processes; Exit in a library; FailFast | Secret in an argument; end while outputs are on |
| `System.Convert`, `System.Int32`, `System.Double`, `System.Decimal`, `System.Enum` | Culture; exception on bad text; rounding to even; any number as enum | "1,5" and "1.5" in two cultures; "", null, a very large number |
| `System.DateTime`, `System.DateTimeOffset`, `System.TimeZoneInfo`, `System.Threading.Timer` | Local time twice or never at the change of the clock; Kind is lost in a file; timers run at the same time | The hour of the change; clock set back; work that takes longer than the period |
| `System.GC`, `System.WeakReference` | Object collected while native code uses it; pauses | Collect at each step; longest pause under load |
| `System.Random`, `System.Guid` | Not for secrets; same seed | Draw many values after a restart |
| `System.Uri`, `System.UriBuilder` | Host that looks like another; file: and UNC paths; user part | https://good@bad.example, //server/share, an address inside the plant |
| `System.Lazy`, `System.Threading.ThreadLocal`, `System.Threading.AsyncLocal` | Exception is kept for ever; value of another request on the same thread | First use fails; two requests on one thread |
| `System.IO.BinaryReader`, `System.IO.Stream` | Read gives fewer bytes than asked; length from outside | One byte at a time; length 0, negative and very large |
| `System.IO.File`, `System.IO.Path`, `System.IO.Directory`, `System.IO.FileInfo` | Path that leaves its folder; Path.Combine with a full path; links; half written file after a power loss | ../x, C:\x, a link, a device name such as CON; end the process while writing |
| `System.IO.FileSystemWatcher` | Events are lost when the buffer is full; file is not complete yet | A thousand files at once; slow writer |
| `System.IO.Compression.ZipFile`, `System.IO.Compression.ZipArchiveEntry` | Entry named ../x; a small file that becomes a very large one | Such an archive; limit on the unpacked size |
| `System.IO.Pipes.NamedPipeServerStream`, `System.IO.MemoryMappedFiles.MemoryMappedFile` | Every program on the computer can connect; name taken by another program first | Connect as another user; start a program with the same name first |
| `System.Diagnostics.Process`, `System.Diagnostics.ProcessStartInfo` | Command line with outside text; UseShellExecute opens anything; output that is never read blocks | Space, quote and & in each value; long output; path without quotes |
| `System.Diagnostics.Debug`, `System.Diagnostics.Trace`, `System.Diagnostics.EventLog` | Assert with side effects is gone in Release; secrets in the log | Release build; search the log for the password of the test |
| `System.Net.Sockets.Socket`, `System.Net.Sockets.TcpClient`, `System.Net.Sockets.TcpListener`, `System.Net.Sockets.UdpClient` | Message in pieces or two at once; no time limit; open on all networks; Connected says little | One byte at a time; two messages in one packet; pull the cable; connect from another network |
| `System.Net.Security.SslStream`, `System.Net.ServicePointManager` | Certificate callback that returns true; old TLS version fixed in code; setting for the whole process | Own certificate, wrong name, expired; list the versions that are accepted |
| `System.Net.Http.HttpClient`, `System.Net.WebClient`, `System.Net.HttpWebRequest` | One client for each call uses up ports; no time limit; address from outside | Many calls; address of an inner system; redirect to http |
| `System.Net.HttpListener`, `System.Net.Dns` | Open prefix http://+; name as proof of who somebody is | Call from another computer; other answer from the name server |
| `System.Data.SqlClient.SqlCommand`, `System.Data.Common.DbCommand`, `System.Data.DataSet`, `System.Data.DataTable` | Statement from text; types named in the XML of a DataSet; formula in Compute | Quote in each value; DataSet file with a foreign type |
| `System.Runtime.Serialization.Formatters.Binary.BinaryFormatter`, `System.Runtime.Serialization.NetDataContractSerializer`, `System.Web.UI.LosFormatter`, `System.Web.UI.ObjectStateFormatter`, `System.Runtime.Serialization.Formatters.Soap.SoapFormatter` | Data decides which code runs. No safe use | Object of a harmless type of your own that leaves a mark |
| `System.Xml.XmlDocument`, `System.Xml.XmlTextReader`, `System.Xml.XmlReader`, `System.Xml.Xsl.XslCompiledTransform` | References to files and addresses, above all in versions before 4.5.2; script in a stylesheet | File with a reference to a harmless file; nested entities; stylesheet with document() |
| `System.Text.RegularExpressions.Regex` | Time without end; $ matches before a last line break; culture with IgnoreCase | Long text that almost matches; "abc\n" |
| `System.Text.Encoding` | Default differs between computers; bad bytes become ? without an error | Bytes that are no text; characters outside of ASCII |
| `System.Security.Cryptography.Aes`, `System.Security.Cryptography.RijndaelManaged`, `System.Security.Cryptography.AesGcm` | ECB, fixed IV, no proof that data is unchanged; nonce used twice | Change one bit; encrypt the same text twice |
| `System.Security.Cryptography.MD5`, `System.Security.Cryptography.SHA1`, `System.Security.Cryptography.DES`, `System.Security.Cryptography.TripleDES`, `System.Security.Cryptography.RC2` | Broken or too weak | Where the result decides something |
| `System.Security.Cryptography.Rfc2898DeriveBytes`, `System.Security.Cryptography.PasswordDeriveBytes` | 1,000 rounds and SHA-1 by default | Rounds and hash in use |
| `System.Security.Cryptography.ProtectedData`, `System.Security.Cryptography.CspParameters` | LocalMachine opens it to every program of the computer | Read as another user |
| `System.Security.Cryptography.X509Certificates.X509Certificate2`, `System.Security.Cryptography.X509Certificates.X509Chain`, `System.Security.Cryptography.X509Certificates.X509Store` | Loads a key file into the machine; chain not read; revocation off; import into Root | Own, expired and withdrawn certificate |
| `System.Security.SecureString`, `System.Security.Permissions.PrincipalPermissionAttribute`, `System.Security.Policy.Evidence` | Protects little or nothing on current .NET | Whether anything still depends on it |
| `System.Threading.Thread`, `System.Threading.ThreadPool`, `System.Threading.Tasks.Task`, `System.Threading.Tasks.Parallel` | Exception ends the program or gets lost; pool without free threads; Abort in the middle of a change | Exception in each; hundreds of slow jobs at once |
| `System.Threading.Monitor`, `System.Threading.Mutex`, `System.Threading.SemaphoreSlim`, `System.Threading.ReaderWriterLockSlim` | Not released after an exception; Mutex with a Global name that others take | Exception inside; other program that holds the name |
| `System.Runtime.InteropServices.Marshal`, `System.Runtime.InteropServices.GCHandle`, `System.Runtime.InteropServices.DllImportAttribute`, `System.Runtime.InteropServices.NativeLibrary` | Wrong size, memory freed twice or never, DLL found in another folder | x86 and x64; structure compared with the C header; DLL with the same name in the start folder |
| `System.Runtime.CompilerServices.Unsafe`, `System.Runtime.InteropServices.MemoryMarshal`, `System.Runtime.InteropServices.CollectionsMarshal` | No check at all | Length one beyond; list that grows while a span on it is open |
| `System.Reflection.Assembly`, `System.Reflection.MethodInfo`, `System.Reflection.Emit.ILGenerator` | Loads and calls anything by name | Name from outside; file in a folder that others can write |
| `Microsoft.Win32.Registry`, `Microsoft.Win32.RegistryKey` | Value of the user decides something of the machine; 32 and 64 bit views | Change it as a normal user |
| `System.ServiceProcess.ServiceBase` | OnStart takes too long; OnStop does not end the work; too many rights | Start with the plant network down; stop during a write |

## Library: language core and runtime

| Namespace | Risk | What to test |
|---|---|---|
| `System` | See the table of types above. Overflow, null, culture, time, events | Edge values; two cultures; the hour when the clock changes |
| `System.Runtime.*` | Settings of the runtime, version of the target, memory limits | Settings of the product, not of the test |
| `System.Runtime.CompilerServices.*`, `System.Runtime.ConstrainedExecution`, `System.Runtime.ExceptionServices`, `System.Runtime.Versioning.*`, `System.Runtime.DesignerServices`, `System.Runtime.Hosting.*` | Unsafe, ConditionalWeakTable, HandleProcessCorruptedStateExceptions; mostly used by the compiler | Every direct use |
| `System.Runtime.InteropServices.*` | Border to C, C++ and COM: sizes, lifetime, errors that nobody reads | Structure and signature against the header; x86, x64 and ARM; SetLastError |
| `System.Runtime.Intrinsics.*` | Instruction that this processor does not have; reads without limits | IsSupported on the oldest computer in the plant; end of an array |
| `System.Runtime.Loader.*` | Loads code into the process; context that is never freed | DLL from a folder that others can write |
| `System.Reflection.*`, `System.Dynamic.*`, `Microsoft.CSharp.*` | Calls and opens anything by name; code made while running | Name from outside; private member that a new version renames |
| `System.Diagnostics.*` | Commands, performance counters, traces, stack; Debug.Assert | Release build; output that is not read; counter that is missing |
| `System.Diagnostics.Eventing.*`, `System.Diagnostics.Tracing.*`, `System.Diagnostics.Metrics` | Log full, no right to write, secret in an event | Full log; user without rights |
| `System.Configuration.*`, `Microsoft.Extensions.Configuration.*`, `Microsoft.Extensions.Options`, `Microsoft.Extensions.Primitives` | Secret in clear; missing value; value of another environment wins | Missing key; order of the sources; file that a user can change |
| `System.Resources.*`, `System.Globalization`, `Microsoft.Extensions.Localization.*`, `Microsoft.AspNetCore.Localization.*` | Resource files can hold stored objects; culture from the request changes numbers | .resx from outside; German and Turkish culture |
| `Microsoft.Win32.*`, `Microsoft.IE` | Registry, handles and events of Windows | Normal user; 32 and 64 bit |

## Library: text, numbers and collections

| Namespace | Risk | What to test |
|---|---|---|
| `System.Text`, `System.Text.Encodings.*`, `System.Text.Unicode`, `Microsoft.Extensions.WebEncoders.*` | Default encoding; bad bytes; encoder for the wrong place | Bytes that are no text; quote inside an attribute and inside a script |
| `System.Text.Json.*`, `System.Json` | Unknown or missing fields pass; depth; types named in the data when switched on; numbers as text | Missing field, field twice, 100 levels, 1e999, null |
| `System.Text.RegularExpressions`, `System.Web.RegularExpressions` | Time without end; last line break | Long text that almost matches; a time limit |
| `System.Numerics.*`, `System.Buffers.*` | Size of a number from outside; pool memory with old secrets, or used after it was given back | Very long number; read after Return |
| `System.Collections.*`, `System.Linq`, `System.Linq.Expressions.*` | Two threads on a List or Dictionary; no limit on the size; order; key that changes | Two threads; a million entries; change the key object |
| `System.ComponentModel.*`, `System.AddIn.*` | Converters and designers make types from text; MEF loads every DLL of a folder | Foreign DLL in the add-in folder; type name in a text |
| `System.CodeDom.*` | Compiles text into code | Any part of the text that comes from outside |

## Library: threads and time

| Namespace | Risk | What to test |
|---|---|---|
| `System.Threading`, `System.Threading.Tasks.*`, `System.Threading.Channels`, `System.Threading.RateLimiting`, `System.Timers` | Race, deadlock, lost exception, starved pool, queue without a limit, timer that overlaps itself | Two threads at the same step; screen thread; hundreds of slow jobs; stop while it works |
| `System.Reactive.*` | Subscription that nobody ends; exception that ends the stream; events faster than the work | Exception in a handler; 24 hours; close the window |
| `System.Transactions.*` | Transaction that is not completed, or too long; distributed coordinator open on the network | Exception before Complete; time limit; two databases |
| `System.EnterpriseServices.*` | COM+ parts with their own identity and rights | Call as another user; identity of the application |

## Library: files, archives and stored data

| Namespace | Risk | What to test |
|---|---|---|
| `System.IO.*`, `Microsoft.Extensions.FileProviders.*`, `Microsoft.Extensions.FileSystemGlobbing.*` | Path, link, half written file, short reads, temporary file with a known name | ../x; end the process while writing; full disk; read-only disk |
| `System.IO.Compression`, `System.IO.Packaging`, `System.Formats.Tar` | Path of an entry, size after unpacking, links | Archive with ../x, with a link, and a small one that becomes large |
| `System.IO.Ports` | Pieces, noise, cable pulled out, event on another thread, port held after an error | One byte at a time; wrong checksum; no answer; USB adapter pulled out |
| `System.IO.Pipes`, `System.IO.MemoryMappedFiles` | Other programs on the computer can join | Other user; name taken first; wrong length |
| `System.IO.IsolatedStorage`, `System.IO.Log` | Not protected from the user of the computer | Read and change it with an editor |
| `System.Runtime.Serialization.*`, `System.Formats.Nrbf` | BinaryFormatter and its relatives let data run code; old data with a new class | Harmless type of your own that leaves a mark; file of the old version; System.Formats.Nrbf reads without making objects |
| `System.Xml.*`, `System.Xaml.*`, `Microsoft.AspNetCore.Mvc.Formatters.Xml` | References from outside, very large documents, types named in XAML | Reference to a harmless file; nested entities; XAML with ObjectDataProvider |
| `System.Formats.Asn1`, `System.Formats.Cbor` | Length inside the data; indefinite length | Length one beyond, nested deeply, trailing bytes |
| `Newtonsoft.Json.*` | TypeNameHandling makes any type; depth before 13.0.1 | $type with a harmless type; 100,000 brackets |
| `System.Drawing.*`, `System.Media`, `System.Speech.*`, `System.Printing.*` | Pictures from outside need much memory; GDI handles that are never freed; System.Drawing is Windows only since .NET 7 | Very large and broken picture; handles after 10,000 redraws; no printer |

## Library: network

| Namespace | Risk | What to test |
|---|---|---|
| `System.Net`, `System.Net.Cache`, `System.Net.Configuration`, `System.Net.Mime`, `System.Net.NetworkInformation`, `System.Net.PeerToPeer.*`, `System.Net.Internals` | Old TLS; global settings; address and name as proof; ping as a sign that a controller works | Own certificate; redirect; other network card; controller in STOP that still answers a ping |
| `System.Net.Sockets`, `System.Net.Quic`, `System.Net.WebSockets`, `System.Net.ServerSentEvents` | Pieces, no end, no time limit, open on all networks, any origin | One byte at a time; no answer; second message in the same packet; other origin |
| `System.Net.Security`, `System.Security.Authentication.*` | Certificate accepted without a look; old versions; name not compared | Own, expired, wrong name, withdrawn |
| `System.Net.Http.*`, `Microsoft.Extensions.Http.*`, `Microsoft.Net.Http.Headers` | Address from outside, no time limit, headers with secrets that follow a redirect | Address of an inner system; slow server; redirect to another host |
| `System.Net.Mail` | Extra receivers through a line break; no TLS | Line break in subject and address |
| `System.DirectoryServices.*` | Filter from text; login without a password counts as success; no TLS | * and ( in the name; empty password |
| `System.Management.*` | WMI query from text; changes on other computers | Quote in each value; user without rights |
| `System.Messaging.*`, `System.ServiceModel.MsmqIntegration` | BinaryMessageFormatter; queue open to everybody; message lost or twice | Message of another program; same message twice |

## Library: services and remote calls

| Namespace | Risk | What to test |
|---|---|---|
| `System.ServiceModel.*`, `Microsoft.VisualBasic.Vsa` | WCF: security mode None, metadata and errors open, no limits, one object for all callers | Call without login; large message; two callers at once; ?wsdl from outside |
| `System.Runtime.Remoting.*` | Gives control to whoever reaches the port. Gone in .NET Core | Whether the port is open; plan to replace it |
| `System.Data.Services.*`, `System.Web.Services.*` | ASMX and OData: method without a check of rights; every table readable; test page open | Each method without login; $filter on fields that are not shown |
| `Microsoft.AspNetCore.SignalR.*`, `Microsoft.AspNetCore.Http.Connections.*`, `Microsoft.AspNetCore.WebSockets`, `Microsoft.AspNetCore.Connections.*` | Hub method without a right; any page can connect; message without a limit | Each method as a guest; other origin; large message |
| `System.ServiceProcess.*`, `System.Configuration.Install`, `Microsoft.Extensions.Hosting` | Rights of the service, start order, stop during work | Network not ready at the start; stop during a write to the plant |

## Library: web

| Namespace | Risk | What to test |
|---|---|---|
| `System.Web`, `System.Web.UI.*`, `System.Web.Handlers`, `System.Web.SessionState`, `System.Web.Util`, `System.Web.Mobile` | Text written into the page, ViewState, session number, request validation as the only protection | Script text in each field; changed ViewState; session number before and after login |
| `System.Web.Security.*`, `System.Web.Configuration.*`, `System.Web.Management`, `System.Web.Profile`, `System.Web.ApplicationServices`, `System.Web.ClientServices.*` | machineKey, forms ticket, membership with old hashes, settings that open the site | Key in web.config; ticket after logout; hash format |
| `System.Web.Hosting`, `System.Web.Compilation`, `System.Web.Caching`, `System.Web.Routing`, `System.Web.ModelBinding`, `System.Web.DynamicData.*`, `System.Web.Script.*`, `System.Web.Query.*`, `System.Web.Mail`, `System.Web.Globalization`, `System.Web.Instrumentation`, `System.Web.WebSockets`, `Microsoft.Aspnet.Snapin`, `System.Data.Entity.Design.AspNet` | Page compiled from a file that was uploaded; cache of another user; fields that the form does not show; JSON with types | Upload of .aspx; two users; extra field; __type in JSON |
| `System.Web.Mvc.*`, `System.Web.Http.*`, `System.Web.WebPages.*`, `System.Web.Razor.*`, `System.Web.Helpers`, `Microsoft.Web.Infrastructure.*` | MVC 5, Web API 2 and Web Pages: action without Authorize, field that the form does not show, Html.Raw, no token against foreign calls, errors with details | Each action as guest and as another role; extra field; POST from another page |
| `Microsoft.AspNetCore`, `Microsoft.AspNetCore.Builder.*`, `Microsoft.AspNetCore.Hosting.*`, `Microsoft.AspNetCore.HostFiltering`, `Microsoft.AspNetCore.HttpsPolicy`, `Microsoft.AspNetCore.HttpOverrides`, `Microsoft.AspNetCore.Diagnostics.*`, `Microsoft.AspNetCore.DiagnosticsViewPage.*`, `Microsoft.AspNetCore.MiddlewareAnalysis`, `Microsoft.AspNetCore.Owin` | Order of the parts; developer page; forwarded headers from everybody; host name from the request | Each address without login; false X-Forwarded-For and Host; error in each page |
| `Microsoft.AspNetCore.Server.*` | Limits, open addresses, certificates | Slow and very large request; many connections; all addresses it listens on |
| `Microsoft.AspNetCore.Http.*`, `Microsoft.AspNetCore.Html`, `Microsoft.AspNetCore.WebUtilities`, `Microsoft.AspNetCore.CookiePolicy`, `Microsoft.AspNetCore.Cors.*`, `Microsoft.AspNetCore.HttpLogging`, `Microsoft.AspNetCore.Session` | Header, cookie, upload, open CORS, secrets in the request log | Line break in a header; cookie without Secure; other origin with cookies; password in the log |
| `Microsoft.AspNetCore.Mvc.*`, `Microsoft.AspNetCore.Razor.*`, `Microsoft.AspNetCore.Routing.*`, `Microsoft.AspNetCore.JsonPatch.*`, `Microsoft.AspNetCore.Rewrite.*`, `Microsoft.Extensions.Validation.*` | Action without Authorize, field that the form does not show, route that matches too much, Html.Raw | Each action as guest and as another role; extra field; id of another user |
| `Microsoft.AspNetCore.Components.*`, `Microsoft.JSInterop.*` | Component state that lives for hours on the server; values from the browser; MarkupString; WebAssembly shows everything | Changed values in the browser; two tabs; memory of many circuits; read the downloaded DLLs |
| `Microsoft.AspNetCore.Authentication.*`, `Microsoft.AspNetCore.Authorization.*`, `Microsoft.AspNetCore.Identity.*`, `Microsoft.AspNetCore.Antiforgery` | Token checks switched off; cookie life; no limit on tries; rule that nobody applies | Token of another issuer, expired, unsigned; many wrong passwords; request from another page |
| `Microsoft.AspNetCore.DataProtection.*`, `Microsoft.AspNetCore.Cryptography.*` | Key ring in clear or lost after a restart; same key for several programs | Where the keys lie; restart; second server |
| `Microsoft.AspNetCore.StaticFiles.*`, `Microsoft.AspNetCore.StaticAssets.*`, `Microsoft.AspNetCore.ResponseCaching`, `Microsoft.AspNetCore.ResponseCompression`, `Microsoft.AspNetCore.RequestDecompression`, `Microsoft.AspNetCore.OutputCaching`, `Microsoft.AspNetCore.RateLimiting`, `Microsoft.AspNetCore.SpaServices.*`, `Microsoft.AspNetCore.NodeServices.*` | Files that should not be there; answer of one user given to another; small request that unpacks to a large one | Ask for .config and .pdb; two users; packed request; many requests |
| `Microsoft.Extensions.*`, `Microsoft.Extensions.Caching.*`, `Microsoft.Extensions.Logging.*` | Wrong life time of a service; cache without a limit or shared by users; secrets in logs | Two requests at once; memory after a day; search the log |

## Library: security and cryptography

| Namespace | Risk | What to test |
|---|---|---|
| `System.Security`, `System.Security.Permissions`, `System.Security.Policy`, `System.Security.Principal`, `System.Security.RightsManagement`, `System.Security.Claims` | Code access security that is ignored; login taken from the thread; claims not checked | On current .NET; background task; claim with another issuer |
| `System.Security.AccessControl` | Everyone gets full control; rights are added and old ones stay | List the rights as a normal user |
| `System.Security.Cryptography.*` | Old algorithm, fixed key or IV, signature result ignored, random numbers of Random | Changed bit; second run; list the algorithms; plan for post-quantum keys (ML-KEM and ML-DSA came with .NET 10) |
| `System.IdentityModel.*`, `Microsoft.IdentityModel.*`, `System.IdentityModel.Tokens.Jwt` | Token read and not checked; audience, issuer or time ignored; SAML wrapping | alg none, other key, other audience, expired token |

## Library: databases

| Namespace | Risk | What to test |
|---|---|---|
| `System.Data.*`, `Microsoft.SqlServer.Server` | Statement from text, connection text with a password, connection not closed, null, value cut off | Quote in each value; 1,000 calls; DBNull; text one longer than the column. Hand statements to the SQL skill |
| `Microsoft.EntityFrameworkCore.*` | FromSqlRaw with text; every property saved; lost update; whole table loaded | Quote; two users save the same row; count the queries |

## Library: screens

| Namespace | Risk | What to test |
|---|---|---|
| `System.Windows.Forms.*`, `Microsoft.VisualBasic.*`, `Microsoft.Windows.Input`, `Microsoft.Windows.Themes` | Change from another thread, slow work on the screen thread, double click, old value that looks new, handle leak | Controller that does not answer; double click on start; connection lost while a value is shown; 24 hours of redraws |
| `System.Windows.*`, `System.Windows.Automation.*` | Binding errors that nobody sees, XAML from outside, WebBrowser, memory held by events | Output of binding errors; foreign XAML; open and close a window 1,000 times |
| `System.Workflow.*`, `System.Activities.*`, `Microsoft.CSharp.Activities.*`, `Microsoft.VisualBasic.Activities.*`, `Microsoft.Activities.*`, `System.Runtime.DurableInstancing.*` | Workflow files are code; stored workflows of an old version | Workflow file from outside; restart in the middle |
| `System.Deployment.*`, `System.Runtime.Caching.*`, `System.Device.*`, `System.Windows.Shell` | ClickOnce from http; cache without a limit; position data | Changed setup file; memory after a day |
| `Microsoft.Build.*`, `Microsoft.JScript.*`, `Microsoft.Vsa.*`, `Microsoft.VisualC.*` | Project files run commands; JScript eval | Project file from outside |

## Web and general packages

| Element | Risk | What to test |
|---|---|---|
| `Newtonsoft.Json` | TypeNameHandling other than None; depth before 13.0.1; BSON | $type with a harmless type; 100,000 brackets; version |
| `log4net`, `NLog`, `Serilog`, `Microsoft.Practices.EnterpriseLibrary` | Settings file that a user can change; secrets; line breaks; versions without fixes | Line break in each field; version against osv.dev; full disk |
| `Dapper`, `NHibernate`, `EntityFramework`, `LinqToDB`, `Npgsql`, `MySql.Data`, `Oracle.ManagedDataAccess` | Statement from text; provider without TLS | Quote in each value; TLS of the connection |
| `Microsoft.Owin`, `Owin`, `Nancy`, `ServiceStack`, `CoreWCF`, `HotChocolate`, `Carter`, `FastEndpoints` | Open test pages, unlimited queries, projects without fixes (Nancy) | List every address; query with 50 levels |
| `Grpc`, `Google.Protobuf`, `MessagePack`, `ProtoBuf` | No login by default; Typeless mode of MessagePack; size; unknown fields | Call without login; large message; typeless data |
| `StackExchange.Redis`, `RabbitMQ.Client`, `Confluent.Kafka`, `MassTransit`, `NServiceBus`, `Azure.Messaging`, `Hangfire`, `Quartz` | Open broker, message twice, dashboard open, job data with types | Broker without login; same message twice; /hangfire from outside |
| `IdentityServer4`, `Duende.IdentityServer`, `OpenIddict`, `Microsoft.Identity` | Old versions without fixes; wide scopes; test keys | Version; developer signing key; redirect address |
| `RestSharp`, `Refit`, `Flurl`, `Polly` | Retry of a command that must run once; address from outside | Command whose answer is lost |
| `AutoMapper`, `FluentValidation`, `MediatR` | Fields copied that nobody meant; rule that is never run | Extra field; value beyond each limit |
| `SharpZipLib`, `ICSharpCode.SharpZipLib`, `SharpCompress`, `Ionic.Zip` | Path and size of entries; DotNetZip gets no fixes | Archive with ../x |
| `YamlDotNet`, `CsvHelper`, `ClosedXML`, `EPPlus`, `NPOI`, `iText`, `HtmlAgilityPack`, `HtmlSanitizer` | Tags that name types; formulas in cells; very large files | =1+1 in a field that is exported; large file |
| `Renci.SshNet`, `FluentFTP`, `MailKit`, `Org.BouncyCastle` | Host key not compared; old algorithms | Other host key; list of algorithms |
| `SixLabors.ImageSharp`, `SkiaSharp`, `Magick`, `Emgu.CV`, `OpenCvSharp` | Broken pictures in native code; memory | Broken and very large picture |
| `Microsoft.ML`, `Microsoft.SemanticKernel`, `Microsoft.Extensions.AI`, `Azure.AI`, `OpenAI`, `Microsoft.ML.OnnxRuntime` | Answer of a model used as a command; model file from outside; secrets in a prompt | Answer that is wrong, late or empty; tool call without a person |
| `Xunit`, `NUnit`, `Moq`, `Microsoft.VisualStudio.TestTools` | Test code and test keys in the product | Test DLLs in the shipped folder |
| `Microsoft.Web.WebView2`, `CefSharp`, `Avalonia`, `Microsoft.Maui`, `Xamarin`, `Prism`, `ReactiveUI`, `DevExpress`, `Telerik` | Web content with access to the program; Xamarin and old Telerik versions without fixes | Foreign page in the view; version |

## Plant, device and operator packages

| Element | Risk | What to test |
|---|---|---|
| `Opc.Ua`, `OpcLabs`, `Opc.UaFx`, `UnifiedAutomation` | Security None, anonymous, every certificate accepted, status and time ignored, own server without limits | Connect without encryption; own certificate; status Bad; old time; subscription lost |
| `Opc.Da`, `OpcRcw`, `OPCAutomation`, `TitaniumAS.Opc`, `OpcCom` | OPC Classic over DCOM: wide rights, blocked after the Windows hardening of 2022 and 2023 | Rights in dcomcnfg; same computer only; quality |
| `Sharp7`, `S7.Net`, `Snap7`, `HslCommunication` | No login: any program can write, stop and start; error code that nobody reads. Look-alike packages with sabotage exist | List every write; block that is missing; controller in STOP; exact package name and hash |
| `NModbus`, `EasyModbus`, `FluentModbus`, `Modbus` | No login; register from 0 or 1; word order; unit number | Exception answer; wrong unit; two words changed between two reads |
| `libplctag`, `Sres.Net.EEIP`, `CIP`, `RSLinx`, `RockwellSoftware`, `Logix` | Tag names, types and array ends; no login without CIP Security; FactoryTalk interfaces that change the project | Tag of another type; path to another slot; online edit by the program |
| `TwinCAT`, `Beckhoff` | ADS route opens the whole controller; handle after a restart; notification on another thread | Route list; restart of the runtime; AMS address of another computer |
| `Siemens.Engineering`, `Siemens.Simatic`, `Siemens.Sinumerik`, `Siemens.CP` | TIA Openness and other interfaces load, compile and change projects; PLCSIM is no controller | Every Download and Compile; user group Siemens TIA Openness; version of the portal |
| `FTOptix`, `UAManagedCore` | NetLogic runs in the HMI: ExportMethod can be called by every event; no time limit | Method with wrong values; long work; stop while it runs |
| `Iec61131Lib`, `Eclr` | C# inside a PLCnext controller: no waiting, no allocation, no exception in the cycle | Longest cycle; exception; restart warm and cold |
| `ArchestrA`, `aaGr`, `Wonderware`, `aaHistClient` | System Platform objects: scripts write to the plant with the rights of the engine; old formatter in some versions | Rights of the engine; advisories of the version; deploy by a program |
| `Scada.AddIn`, `CitectScada`, `Iconics`, `Proficy`, `GeCimplicity` | Add-ins of zenon, Citect, ICONICS, iFIX and Cimplicity run inside the SCADA system | Add-in that throws or hangs; who can replace its DLL |
| `OSIsoft`, `Aveva.Pi`, `InfluxDB`, `Canary`, `Proficy.Historian` | Historian: gaps, bad quality stored as good, local time, write back to the plant | Connection lost for an hour; bad quality; hour when the clock changes |
| `BACnet`, `System.IO.BACnet`, `Knx`, `Knx.Falcon`, `Tridium` | Building automation: write priority, value that stays, KNX without Secure | Write at priority 8 and release with null; device that disappears |
| `IEC61850`, `lib60870`, `Dnp3`, `Automatak` | Select before operate, time, quality and test flag, sequence | Operate without select; test flag; old time |
| `Gurux` | Meters: default keys and passwords; disconnect of a customer | Low level password; disconnect without a second release |
| `MQTTnet`, `uPLibrary.Networking.M2Mqtt`, `M2Mqtt`, `SparkplugNet` | Anybody on the broker can publish; kept and repeated messages | Command from another client; retained and duplicate message; broker gone |
| `Lextm.SharpSnmpLib`, `SnmpSharpNet` | public and private; version 1 and 2 without protection | Default community; set from another computer |
| `Fanuc`, `Focas1`, `OpenCNC`, `ABB.Robotics`, `KukaRoboter`, `UniversalRobots`, `Mitsubishi`, `MelsecNet`, `Omron`, `FinsNet` | Machine tools, robots and controllers: start, offset and program change without login | List every write; mode switch of the machine; return code |
| `Peak.Can`, `canlibCLSNET`, `vxlapi_NET`, `Ixxat` | CAN and J1939: any node can send; bus off | Same identifier twice; bus off; full buffer |
| `Kepware`, `Matrikon`, `Softing`, `Cogent` | Gateways between protocols: login and configuration interface | Configuration interface from outside; anonymous access |

## Small devices

| Element | Risk | What to test |
|---|---|---|
| `nanoFramework`, `System.Device.Gpio`, `System.Device.I2c`, `System.Device.Spi`, `System.Device.Pwm`, `System.Device.Wifi`, `Iot.Device` | Memory that ends, no watchdog, state of pins at the start and the end, Wi-Fi password in the program | Run for a day; pull the power during a write; state of each pin after an exception |
| `Microsoft.SPOT`, `GHIElectronics`, `Meadow`, `SecretLabs`, `Netduino` | .NET Micro Framework gets no fixes since 2015; old TLS | TLS versions; plan to replace it |
| `Microsoft.WindowsCE`, `Microsoft.WindowsMobile`, `Symbol`, `Intermec`, `Honeywell.Mobility`, `OpenNETCF` | Compact Framework on handhelds and panels; Windows CE is out of support | Files on the SD card that start by themselves; TLS versions |
| `UnityEngine`, `Godot` | Training simulators and digital twins: files that hold code; asset bundles from outside | Bundle from another source; the way from the twin to the real plant |

## Build files and settings

| File | Risk | What to test |
|---|---|---|
| `*.csproj`, `*.props`, `*.targets`, `Directory.Build.props`, `Directory.Packages.props` | Commands and downloads in the build; warnings off; version range; debug settings in the release | Read every Exec, Target and import; build twice and compare the DLLs |
| `packages.config`, `project.json`, `paket.dependencies`, `packages.lock.json`, `global.json` | Version that nobody fixed; install scripts of old packages; SDK that rolls forward | Restore with --locked-mode; list of packages against osv.dev |
| `nuget.config` | Several sources without a mapping; http; password in clear | Package name that exists in both sources |
| `web.config`, `app.config`, `machine.config`, `*.exe.config` | Key, password, debug, errors for everybody, old behavior switched on | The file on the running system, not the one in the source |
| `appsettings.json`, `secrets.json`, `launchSettings.json`, `*.runtimeconfig.json` | Secret in clear; settings of another environment; switches of the runtime | Which file wins; environment variables of the service |
| `*.aspx`, `*.ascx`, `*.cshtml`, `*.razor`, `*.xaml` | Code inside of pages that no compiler of the project reads | Each place that writes a value into the page |
| `*.dll`, `*.exe`, `*.pdb`, `*.deps.json` | Code without a source; debug build; missing protection; build paths | Compare the shipped files with a build of your own |
| `*.snk`, `*.pfx`, `*.application`, `*.manifest`, `*.msix`, `*.wxs`, `*.iss` | Private key beside the source; rights of the program and its folder; update from http | Install as a normal user; change the update on its way |
| `Dockerfile`, `*.service`, `install.cmd`, `*.ps1` | Runs as root or LocalSystem; Development on the running system; debug build | User, rights and environment of the running process |
