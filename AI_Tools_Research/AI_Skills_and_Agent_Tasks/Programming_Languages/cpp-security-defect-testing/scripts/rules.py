#!/usr/bin/env python3
"""Every check in one table: weakness, how to prove it, how to repair it, and how serious it is by nature.

  python3 rules.py            list the checks
  python3 rules.py --write    rebuild references/checks.md and references/coding-standards.md from this table

kind: run      outside input here can take over the program or corrupt memory
      expose   a security control or data is weak
      rely     reliability, logic or portability
proof: T = needs a test (prove.py), I = settled by reading the line or the build

CPP- checks are about C++. C- checks come from c-security-defect-testing, because the same mistake is possible in C++ code.
"""
import os
import re
import sys

GROUPS = {'OWN': 'Ownership and memory', 'LIF': 'Lifetime of objects, references and views', 'LAM': 'Lambdas and callbacks', 'COR': 'Coroutines', 'ITR': 'Containers and iterators', 'ALG': 'Algorithms, ordering and hashing', 'STR': 'Text', 'CLS': 'Classes, constructors and copying', 'MOV': 'Moving objects', 'POL': 'Inheritance, virtual functions and casts', 'UNI': 'Union, variant, optional, expected and enum', 'EXC': 'Exceptions and errors', 'TMP': 'Templates, concepts and macros', 'UND': 'Undefined behavior and order of setup', 'NUM': 'Numbers, sizes, time and units', 'CON': 'Threads, locks, atomics and tasks', 'IOS': 'Files and streams', 'SER': 'Messages, parsers and stored objects', 'CMD': 'Commands and programs', 'SQL': 'Databases', 'CRY': 'Cryptography', 'TLS': 'TLS and certificates', 'SEC': 'Secrets', 'NET': 'Network and serial input', 'WIN': 'Windows: COM, DCOM, ATL, MFC, C++/CLI, WinRT', 'MAC': 'macOS and iOS', 'QTF': 'Qt and QML', 'LIB': 'Class libraries', 'EMB': 'Embedded, firmware and RTOS', 'SAF': 'Functional safety and control behavior', 'ACC': 'Access to functions', 'CTL': 'C++ in controllers, HMI, SCADA and robots', 'AIR': 'AI runtimes and GPU code', 'KRN': 'Kernel and drivers', 'FFI': 'Boundaries with other languages', 'ABI': 'Mixed builds and binary interfaces', 'BLD': 'Build, packages and compiled files', 'DIS': 'Disclosure and debug code', 'QLT': 'Quality and maintainability', 'TCH': 'Embedded compilers and their projects', 'OLD': 'Legacy backlog: old versions, compilers and libraries', 'ANA': 'Reported by a compiler, analyzer or sanitizer'}
C_GROUPS = {"MEM": "Memory", "INT": "Integers", "FMT": "Format strings", "FIL": "Files", "PRV": "Privileges and environment", "CRY": "Cryptography", "NET": "Network", "CON": "Signals, interrupts and locks", "ERR": "Error handling", "LOG": "Logic",
            "RES": "Resources", "UND": "Undefined behavior", "EMB": "Embedded and RTOS", "KRN": "Kernel", "FFI": "Boundaries with other languages", "DIS": "Disclosure", "BLD": "Compiled files", "SAF": "Control behavior", "QLT": "Quality", "WIN": "Windows", "MAC": "macOS and iOS", "OLD": "Old functions"}
CPP = """
OWN-01|CWE-762|run|T|new released with free(), or malloc released with delete|Run the path under the address sanitizer|Release with the partner of what allocated it, or a smart pointer
OWN-02|CWE-762|run|T|new[] released with delete, or new released with delete[]|Run the path under the address sanitizer|std::vector, or std::unique_ptr<T[]>
OWN-03|CWE-416|run|T|Object used after delete|Run the path under the address sanitizer|One owner with std::unique_ptr, and end the use before it
OWN-04|CWE-415|run|T|Object deleted twice|Run both paths under the address sanitizer|One owner
OWN-05|CWE-415|run|T|Two smart pointers made from the same raw pointer|Let both go out of scope under the address sanitizer|Copy the shared_ptr, or make_shared once
OWN-06|CWE-416|run|T|Smart pointer made from this, a reference or a local object|Let it go out of scope under the address sanitizer|enable_shared_from_this, or no ownership
OWN-07|CWE-401|rely|T|Raw new with an early return or throw before the delete|Take the error path under the leak checker|make_unique, or a member that owns it
OWN-08|CWE-401|rely|T|Result of release() is thrown away, so nobody frees the object|Count the objects under the leak checker|reset(), or store the result
OWN-09|CWE-416|run|T|Pointer from get() kept after its smart pointer is gone or was reset|Reset the owner, then use it|Keep a shared_ptr or weak_ptr, or shorten the use
OWN-10|CWE-401|rely|T|shared_ptr objects point at each other in a circle and are never freed|Drop all outside owners and count destructors|weak_ptr for the way back
OWN-11|CWE-476|rely|T|weak_ptr::lock() result used without a check|Let the object die first|Test the result, then use that copy
OWN-12|CWE-367|run|T|weak_ptr::expired() checked, then lock() or the object used; it can die in between|Delete it between the two under the thread sanitizer|One lock(), and test its result
OWN-13|CWE-665|run|T|shared_from_this() called in a constructor, or on an object no shared_ptr owns|Create it that way and see bad_weak_ptr or a crash|A factory function that makes the shared_ptr first
OWN-14|CWE-762|run|T|Smart pointer with the wrong deleter: array, file, handle or C library object|Let it go out of scope under the address sanitizer|The right deleter as part of the type
OWN-15|CWE-762|run|T|Memory allocated in one module and released in another with its own heap|Run both modules built with different runtimes|Release in the module that allocated, or a shared allocator interface
OWN-16|CWE-131|run|T|Array size for new[] from outside without a limit|Pass a huge and a negative count|Check the range first, and catch std::bad_array_new_length
OWN-17|CWE-690|rely|I|Result of new compared with NULL; plain new throws, so the check never runs|Inspection. Read the call|Handle std::bad_alloc, or new (std::nothrow) with a check
OWN-18|CWE-690|rely|T|new (std::nothrow) result used without a check|Make the allocation fail|Check it
OWN-19|CWE-787|run|T|Placement new into storage that is too small or not aligned|Run under the undefined behavior sanitizer|alignas and a static_assert on size
OWN-20|CWE-404|rely|T|Object made with placement new is never destroyed, or destroyed twice|Count constructor and destructor calls|std::destroy_at once, or std::optional
OWN-21|CWE-762|rely|I|Class has its own operator new without the matching operator delete|Inspection. Read the class|Both, with the same forms
OWN-22|CWE-404|expose|T|delete through a void or incomplete type; the destructor does not run|Count destructor calls|Delete where the type is complete
OWN-23|CWE-762|rely|T|Own allocator breaks the rules: unequal allocators, wrong alignment or wrong size on release|Move and swap containers under the address sanitizer|Follow allocator_traits, and state the equality
OWN-24|CWE-416|run|T|pmr container lives longer than its memory resource|Destroy the resource first under the address sanitizer|Declare the resource before the container
OWN-25|CWE-14|expose|T|Secret stays in memory after std::string, vector or smart pointer releases it|Search the freed memory in a test process|An allocator that clears, and no copies through std::string
OWN-26|CWE-787|run|T|Type that needs more alignment than plain new gives, before C++17|Check the address under the undefined behavior sanitizer|C++17 aligned new, or an aligned allocator
OWN-27|CWE-755|rely|I|Own new_handler, terminate handler or replaced operator new breaks its duty: returns when it must not, or throws the wrong type|Inspection. Read the function|What the standard asks of each
LIF-01|CWE-562|run|T|Reference, pointer or view to a local object returned|Read the result after the call under the address sanitizer|Return by value
LIF-02|CWE-416|run|T|string_view or span made from a temporary|Read it on the next line under the address sanitizer|Keep the owner alive in a named variable
LIF-03|CWE-416|run|T|c_str() or data() of a temporary string kept in a pointer|Read it on the next line under the address sanitizer|Keep the string in a named variable
LIF-04|CWE-416|run|T|string_view, span or reference kept in a class; the source can die first|Destroy the source, then use the object|Own a copy, or document and enforce the lifetime
LIF-05|CWE-416|run|T|Reference bound to an element of a temporary, or to what its member function returns; its life is not extended|Read it under the address sanitizer|Store the whole object by value
LIF-06|CWE-416|run|T|Range-based for over a function result that points into a temporary; safe only from C++23 on|Build with the project's standard under the address sanitizer|Name the object before the loop
LIF-07|CWE-562|run|T|Conditional operator or std::min, std::max returns a reference to a temporary|Use the result later under the address sanitizer|Take the result by value
LIF-08|CWE-416|run|T|initializer_list kept longer than the statement that made it|Read it later under the address sanitizer|Copy into a container
LIF-09|CWE-416|run|T|Proxy object, such as vector<bool> or an expression template, kept with auto|Change the source and read the value|Name the real type
LIF-10|CWE-825|run|T|Reference or pointer member used after the object was moved, copied or resized away|Move the owner and use it|Refresh it in the move operations, or keep an index
LIF-11|CWE-824|run|T|Object used before its constructor ran or after its destructor|Run under the address sanitizer|Order the lifetimes, and no use in between
LIF-12|CWE-416|run|T|Callback, timer or event still registered when the object is destroyed|Destroy the object, then fire the event|Unregister in the destructor, or hold a weak_ptr
LIF-13|CWE-562|run|T|Function returns a reference to an argument that may be a temporary|Call it with a temporary under the address sanitizer|Return by value, or delete the overload for temporaries
LIF-14|CWE-416|run|T|Object deletes itself (delete this) and is used afterward|Follow the path under the address sanitizer|End the function at once, or move ownership outside
LIF-15|CWE-416|run|T|View from ranges kept after its source changed or died|Change the source under the address sanitizer|std::ranges::to or a copy
LIF-16|CWE-562|run|I|Warning about a dangling reference or a returned local is turned off|Inspection. Read why, and look at each place|Correct the lifetime, not the warning
LAM-01|CWE-416|run|T|Lambda captures a local by reference and runs after the function has returned|Run it later under the address sanitizer|Capture by value, or move into the lambda
LAM-02|CWE-416|run|T|Lambda captures this and is stored, queued or given to a thread|Destroy the object first, then run it|Capture a weak_ptr or shared_ptr, or *this
LAM-03|CWE-416|run|I|Lambda with [=] uses members: it captures the pointer this, not a copy|Inspection. Read which names are members|Name each capture, or [*this]
LAM-04|CWE-1126|rely|I|Default capture hides what a stored lambda keeps alive or shares|Inspection. Read the capture list|Name each capture
LAM-05|CWE-362|run|T|Lambda given to several threads changes what it captured by reference|Run it under the thread sanitizer|A lock, an atomic, or one result for each thread
LAM-06|CWE-476|rely|T|Empty std::function or function pointer is called|Leave it empty and call|Test it, or give a default
COR-01|CWE-416|run|T|Coroutine takes a reference, view or this that can die while it is suspended|Destroy the argument before it resumes|Take parameters by value
COR-02|CWE-416|run|T|Coroutine written as a lambda with captures; the lambda dies before it resumes|Resume it after the lambda is gone|Pass what it needs as parameters
COR-03|CWE-415|run|T|Coroutine handle destroyed twice, resumed after the end, or never destroyed|Follow each path under the address sanitizer|One owner type for the handle
COR-04|CWE-667|rely|T|Lock held over co_await; another thread can release it|Resume on another thread under the thread sanitizer|Release before co_await, or a lock made for coroutines
COR-05|CWE-248|rely|T|Exception in a coroutine is lost because unhandled_exception does nothing|Throw in the body and look at the caller|Store it and throw it again in the caller
ITR-01|CWE-416|run|T|Iterator, pointer or reference used after the container grew, shrank or was cleared|Force it to grow under the address sanitizer|Take it again, or use an index
ITR-02|CWE-416|run|T|Element erased in a loop and the old iterator used again|Erase neighbors under the address sanitizer|it = c.erase(it), or std::erase_if
ITR-03|CWE-416|run|T|Container changed inside a range-based for over it|Run it under the address sanitizer|Collect first, change afterward
ITR-04|CWE-125|run|T|end() read, or a search result used without comparing it with end()|Search for something that is not there|Compare with end() first
ITR-05|CWE-129|run|T|operator[] with an index from outside; it checks nothing|Pass the size, a very large and a negative index|Check it, at(), or a hardened library
ITR-06|CWE-1024|rely|T|Iterators of two different containers in one range|Run with the debug library|Both from the same container
ITR-07|CWE-787|run|T|std::copy, transform or merge writes into a target with too little room|Give a longer source under the address sanitizer|back_inserter, or check the size first
ITR-08|CWE-787|run|T|reserve() used as if it were resize(); elements do not exist yet|Write by index under the address sanitizer|resize(), or push_back
ITR-09|CWE-125|run|T|front(), back(), pop or top on an empty container|Call it empty|Test empty() first
ITR-10|CWE-125|run|T|Three-iterator std::equal, mismatch or is_permutation with a shorter second range|Pass a shorter range under the address sanitizer|The four-iterator form
ITR-11|CWE-670|rely|T|map[key] inserts an element when it only should look|Look for an unknown key and count elements|find(), contains() or at()
ITR-12|CWE-561|rely|T|std::remove without erase leaves the old elements behind|Count the elements afterward|std::erase, or erase(remove(...), end())
ITR-13|CWE-416|run|T|Range of a container inserted into or assigned to the same container|Force it to grow under the address sanitizer|Copy the range first
ITR-14|CWE-191|run|T|size() - 1 on an empty container wraps to a huge number|Pass an empty container|Test empty(), or std::ssize
ITR-15|CWE-823|run|T|Iterator moved past the end with + or std::advance|Run with the debug library|Compare the distance first
ITR-16|CWE-664|run|T|Key of a set or map changed after insertion, through mutable or a pointer|Change it, then search|extract(), change, insert
ALG-01|CWE-697|run|T|Comparison for sort, set or map is not a strict order (uses <=, or NaN)|Sort many equal values under the address sanitizer|Use <, and one rule for NaN
ALG-02|CWE-697|rely|T|Hash and equality of a key do not agree|Insert equal keys and count them|Both from the same members
ALG-03|CWE-697|rely|T|binary_search, lower_bound or merge on data that is not sorted the same way|Pass unsorted data|Sort with the same comparison first
ALG-04|CWE-682|rely|T|std::accumulate with an int start value adds doubles or 64-bit values|Sum values that need more room|Start with the right type
ALG-05|CWE-362|run|T|Parallel algorithm changes shared data in its function|Run under the thread sanitizer|std::reduce with a pure function, or atomics
ALG-06|CWE-670|rely|T|Function object with state gives different results because algorithms copy it|Compare the state afterward|std::ref, or a lambda with outside state
STR-01|CWE-170|run|T|data() of a string_view passed to a function that needs a terminator|Pass a part of a longer text|Make a std::string first
STR-02|CWE-476|run|T|std::string or string_view made from a pointer that can be NULL|Pass NULL|Check first
STR-03|CWE-787|run|T|std::string changed through c_str(), or data() written past size()|Run under the address sanitizer|resize() first, then write only size() characters
STR-04|CWE-626|expose|T|Text with a zero byte is cut at the border between std::string and C functions|Pass allowed\\0rest and compare both sides|Refuse zero bytes at the input
STR-05|CWE-120|run|T|cin >> char array without a width|Type a word longer than the array|std::string, or a width; C++20 checks arrays
STR-06|CWE-125|run|T|find() result npos used as a position or length|Search for something that is not there|Compare with npos first
STR-07|CWE-20|expose|T|stoi, stod or strtod accepts text after the number, or a stream extraction is not checked|Pass 12abc, an empty text and a huge number|std::from_chars, and check the end and the error
STR-08|CWE-176|expose|T|Narrow, wide and UTF-8 text mixed or converted without an error check|Pass text outside of ASCII and broken UTF-8|One encoding inside, and checked conversion at the border
STR-09|CWE-134|run|I|std::vformat, fmt::runtime or printf style format from a variable|Inspection. Read where the format comes from|A format string fixed in the source
STR-10|CWE-1333|expose|T|std::regex on text from outside: stack and time grow without a limit|Pass long repeated text with a time limit|A length limit, or an engine with linear time
STR-11|CWE-704|rely|T|Number assigned or added to a std::string becomes one character|Read the text afterward|std::to_string or std::format
STR-12|CWE-697|rely|T|Text compared with < or sorted as if by language, or by a locale that changes|Compare in two locales|State the rule, and use it on both sides
CLS-01|CWE-415|run|T|Class owns memory or a handle and has no copy operations of its own|Copy it and let both go under the address sanitizer|Members that own themselves, or delete the copy operations
CLS-02|CWE-1098|run|I|Destructor, copy or move written without the others (rule of three or five)|Inspection. Read the class|All five, = default, or none
CLS-03|CWE-416|run|T|Copy assignment releases its own data before it copies from itself|Assign the object to itself under the address sanitizer|Copy and swap
CLS-04|CWE-908|run|T|Member is not set in every constructor|Read it under the memory checker|A default value where the member is declared
CLS-05|CWE-908|run|T|Members listed in another order than declared; one uses another before it is set|Read it under the memory checker|Same order, and turn on -Wreorder
CLS-06|CWE-665|rely|T|Copy, move, swap or comparison forgets a member or the base class|Change each member and compare|= default, or name every member
CLS-07|CWE-908|run|T|memset, memcpy or ZeroMemory on an object that is not trivial; it destroys its hidden parts|Run it, then call a virtual function|Constructors and assignment; static_assert is_trivially_copyable
CLS-08|CWE-697|expose|T|memcmp or a hash over a struct also reads padding bytes|Compare two equal objects made in different ways|Compare member by member, or defaulted ==
CLS-09|CWE-704|rely|T|Constructor with one argument converts silently because it is not explicit|Pass a wrong type and see that it compiles|explicit
CLS-10|CWE-704|rely|T|Conversion operator turns an object into bool or a number where nobody expects it|Compare two different objects|explicit operator
CLS-11|CWE-495|expose|I|Public function returns a writable reference or handle to private data|Inspection. Read the return type|const reference, or a copy
CLS-12|CWE-480|rely|I|Overloaded &&, \\|\\| or comma loses its order of evaluation|Inspection. Read the class|Do not overload them
CLS-13|CWE-820|rely|I|const member function changes shared data through mutable, a cast or a pointer|Inspection. Read the function|Remove it, or a mutex as the mutable member
CLS-14|CWE-573|run|T|Copy constructor or assignment changes the object it copies from|Copy twice and compare|const parameter, or a move
CLS-15|CWE-665|rely|T|Static or thread_local member set up again, or never|Create two objects and compare|One place, constinit where possible
CLS-16|CWE-1188|expose|T|Aggregate or designated initializer leaves a security or safety field at zero without notice|Leave it out and read it|A constructor that demands it
CLS-17|CWE-908|run|I|Handler of a constructor or destructor function-try-block uses members that are already gone|Inspection. Read the handler|No members in that handler
MOV-01|CWE-672|run|T|Object used after std::move|Read it afterward; clang-tidy bugprone-use-after-move finds many|Give it a new value first, or do not move
MOV-02|CWE-415|run|T|Move operation leaves the old object pointing at what it gave away|Destroy both under the address sanitizer|std::exchange(other.p, nullptr)
MOV-03|CWE-460|rely|I|Move operation is not noexcept, so containers copy, or lose elements when it throws|Inspection. static_assert is_nothrow_move_constructible|noexcept
MOV-04|CWE-672|rely|T|std::forward or std::move used twice on the same argument, or in a loop|Look at the second use|Only in the last use
MOV-05|CWE-1176|rely|I|std::move on a const object or on a return value: it copies, or stops the compiler from saving the copy|Inspection. Read the types|Remove it
MOV-06|CWE-672|rely|T|Object moved from in one argument and read in another argument of the same call|Build with two compilers|Separate statements
POL-01|CWE-1079|run|T|Object deleted through a base class without a virtual destructor|Delete it through the base under the address sanitizer|Virtual, or protected and not virtual
POL-02|CWE-843|run|T|static_cast to a derived class from an object of another class|Pass the wrong class under -fsanitize=vptr|dynamic_cast with a check, or a tag that is checked
POL-03|CWE-476|rely|T|dynamic_cast result used without a check for NULL|Pass another class|Check it, or cast to a reference and catch
POL-04|CWE-843|run|T|reinterpret_cast or C cast between types that are not related|Run under the undefined behavior sanitizer|std::bit_cast, memcpy, or a real conversion
POL-05|CWE-704|run|T|const_cast or C cast removes const and the object is changed|Change a const object under the sanitizers|Remove const at the source
POL-06|CWE-573|run|T|Virtual function called in a constructor or destructor; the derived one does not run|See which one runs|Call it after construction, from a factory
POL-07|CWE-665|rely|T|Object sliced: derived object copied into a base by value|Compare it afterward|Reference, pointer, or delete the copy of the base
POL-08|CWE-787|run|T|Array of derived objects used through a base pointer|Step to the second element under the address sanitizer|A container of pointers, or std::span of the derived type
POL-09|CWE-573|rely|I|Function meant to override does not: signature, const or default argument differs|Inspection. Write override and compile|override on every one, and final where it ends
POL-10|CWE-573|rely|T|Default argument of a virtual function differs in the derived class|Call through both types|No default arguments on virtual functions
POL-11|CWE-573|rely|T|Derived function hides the overloads of the base|Call the hidden one|using Base::name
POL-12|CWE-476|run|T|Pure virtual function called during construction or destruction|Run it and see the process stop|No calls before the object is complete
POL-13|CWE-1055|rely|I|Diamond inheritance without virtual base: two copies of the same state|Inspection. Read the class tree|Virtual base, or composition
POL-14|CWE-843|run|I|Built without type information (-fno-rtti) and casts rely on an unchecked tag|Inspection. Read the build and the tag|A checked tag that outsiders cannot set
POL-15|CWE-822|run|T|Type tag or pointer in a message, file or shared memory selects the class or function|Change the tag|Fixed table with a range check
POL-16|CWE-843|run|I|Pointer to member used on a class that does not have it, or offsetof on a type where it is not valid|Inspection. Read both types|The right class; standard layout types only
UNI-01|CWE-843|run|T|Union member read that was not the last one written|Run under the sanitizers, and compare compilers|std::variant, or std::bit_cast
UNI-02|CWE-248|rely|T|std::get on a variant, any or expected without a check; it throws, or is undefined|Put another type in|std::visit, get_if, or has_value
UNI-03|CWE-476|run|T|optional or expected read with * or -> without a check|Leave it empty under a hardened library|has_value() first, or value_or()
UNI-04|CWE-754|rely|T|variant without a value after an exception (valueless_by_exception) is not handled|Throw in an assignment|Handle it, or types that do not throw
UNI-05|CWE-704|run|T|Number from outside cast to an enum without a range check|Pass a value outside the list|Check before the cast, and a default in each switch
EXC-01|CWE-248|rely|T|Exception leaves a destructor, or a function marked noexcept, and ends the process|Throw inside and see terminate|Catch inside, and report it another way
EXC-02|CWE-248|rely|T|Exception leaves main, a thread, a task or an interrupt with nobody to catch it|Throw there and see which state the outputs keep|One outermost handler for each thread that reaches the safe state
EXC-03|CWE-248|run|T|Exception crosses into C code, a callback, a plug-in or another module|Throw through the C caller|Catch at the border, and return an error code
EXC-04|CWE-390|rely|I|catch (...) or an empty handler hides the error and goes on|Inspection. Read the handler|Handle, report, or throw again
EXC-05|CWE-755|rely|I|Exception caught by value and cut to its base class|Inspection. Read the catch|Catch by const reference
EXC-06|CWE-755|rely|I|Base class caught before the derived class, so the second handler never runs|Inspection. Read the order|Derived first
EXC-07|CWE-755|rely|I|throw e instead of throw; loses the real type|Inspection. Read the handler|throw;
EXC-08|CWE-460|run|T|Exception between two steps leaves the object half changed or a resource open|Throw at each step and check the state|Prepare first, then change with steps that do not throw
EXC-09|CWE-667|rely|T|Exception between lock() and unlock() keeps the lock|Throw between them, then try the lock|std::scoped_lock or lock_guard
EXC-10|CWE-252|rely|T|Error code, expected or [[nodiscard]] result is ignored|Make the call fail|Check it
EXC-11|CWE-733|rely|T|Built without exceptions (-fno-exceptions), and library calls that would throw now end the process|Make one fail in that build|Calls with error codes, and a defined end that reaches the safe state
EXC-12|CWE-248|rely|I|Old dynamic exception specification, throw(X): anything else ends the process. Removed in C++17|Inspection. Read the declaration|noexcept, or nothing
EXC-13|CWE-617|rely|T|assert, contract or library hardening check stops the process for data that comes from outside|Send the bad value and look at the outputs|Check in normal code, and define the state after a stop
EXC-14|CWE-209|expose|I|what() text or an internal path is sent to the other side|Inspection. Read the handler|Short text outside, details in the log
EXC-15|CWE-460|run|T|Constructor throws after it took a raw resource; the destructor does not run|Throw there under the leak checker|Members that own themselves
EXC-16|CWE-705|run|T|exit, abort, quick_exit or terminate called in the middle: destructors and safe states are skipped|Call it and read the outputs|Return to one place that ends in order
EXC-17|CWE-758|run|T|setjmp and longjmp jump over objects with destructors, or a C library does|Jump and count destructor calls|Exceptions or error codes; a border around the library
EXC-18|CWE-248|rely|T|Exception thrown before main starts, from a global object|Make it fail there|noexcept setup, or a function called in main
EXC-19|CWE-460|rely|I|Exception type whose copy can throw|Inspection. Read its members|Members that copy without throwing
EXC-20|CWE-394|run|I|Function marked [[noreturn]] returns on some path|Inspection. Read each path|Remove the mark, or end on each path
TMP-01|CWE-704|rely|T|Forwarding constructor or template takes the place of the copy constructor|Copy a non-const object and see which one runs|Constrain it with a concept or enable_if
TMP-02|CWE-758|run|T|Specialization is declared in one file only, so two files use different code (one definition rule)|Build with link time checks (-Wodr) and compare|Declare it beside the template
TMP-03|CWE-758|run|I|Specialization or overload added to namespace std that is not allowed|Inspection. Read the namespace|Own type, or an allowed customization point
TMP-04|CWE-628|rely|T|Unqualified call finds a function of another namespace through its arguments|Look at which one is called|Qualify the call
TMP-05|CWE-704|rely|I|C style variadic function gets an object that is not trivial|Inspection. Read the arguments|Variadic template
TMP-06|CWE-783|rely|I|Function-like macro where a constexpr function, template or constant fits|Inspection. Expand it|constexpr function or inline constant
TMP-07|CWE-573|rely|I|Concept or requires clause that checks nothing|Inspection. Read it|State every operation the template uses, and its meaning
TMP-08|CWE-1121|rely|I|Template depth or number of instances makes the build slow or the program too large for the device|Inspection. Read the map file|Common code in a function without template
TMP-09|CWE-670|rely|T|Default argument, constexpr or if constexpr branch differs by type and one branch is never tested|Instantiate each branch|One test for each branch
UND-01|CWE-758|run|T|Global object uses a global of another file before it is set up (static order)|Link in another order|Function with a static local, or constinit
UND-02|CWE-758|run|T|Global object used after its destructor at the end of the program|Use it from a thread or a later destructor|End threads first, or never destroy it on purpose
UND-03|CWE-758|run|T|Class, inline function or template defined differently in two files|Build with -Wodr and link time optimization|One header, and unnamed namespaces for local types
UND-04|CWE-758|rely|T|Two changes, or a change and a read, in one expression without an order|Build with two compilers and standards|Separate statements
UND-05|CWE-394|run|T|Function that returns a value reaches its end without return|Take that path with optimization on|Return on each path, and -Werror=return-type
UND-06|CWE-457|run|T|Variable read before it has a value. Undefined up to C++23; the C++26 draft gives it a wrong but defined value|Run under the memory checker|Give it a value where it is declared
UND-07|CWE-835|rely|T|Endless loop without an effect; the compiler may remove it|Build with optimization and look|An atomic or volatile access in the loop
UND-08|CWE-733|run|T|std::unreachable, assume or __builtin_unreachable is reached with real data|Send the case|Check first, and refuse
UND-09|CWE-476|run|T|Null pointer test on this or a reference; the compiler removes it|Look at the optimized code|Check before the call
UND-10|CWE-758|run|I|Reserved name, or a lifetime rule broken by std::launder or start_lifetime_as used wrongly|Inspection. Read the line|Own names, and trivial types only
UND-11|CWE-1164|rely|I|Declaration that is read as a function: Type name(); or Type a(Other());|Inspection. Read the line|Braces {}
UND-12|CWE-758|rely|I|Unnamed namespace, static data or non-inline variable in a header: each file gets its own copy|Inspection. Read the header|inline variable, or a source file
UND-13|CWE-1164|rely|I|Side effect inside sizeof, decltype, noexcept or typeid that never happens, or happens when not expected|Inspection. Read the operand|Do the work before
UND-14|CWE-758|run|I|C function pointer or callback with C++ linkage, or va_start on a reference or promoted type|Inspection. Read the declaration|extern "C", and allowed types
NUM-01|CWE-197|run|T|Value cut or its sign changed in a conversion between types|Pass the first value that does not fit|Braces {}, a checked conversion, or std::in_range
NUM-02|CWE-195|run|T|Signed and unsigned compared or mixed; -1 becomes huge|Pass -1|std::cmp_less, or one signedness
NUM-03|CWE-190|run|T|Size or index from outside calculated with an overflow|Pass the largest value under the sanitizer|Checked arithmetic before use
NUM-04|CWE-1335|rely|T|Shift by a negative or too large amount|Run under the undefined behavior sanitizer|Check the amount, or std::rotl
NUM-05|CWE-369|rely|T|Division or remainder by zero, or smallest value by -1|Pass 0 and -1|Check first
NUM-06|CWE-754|run|T|NaN or infinity passes a range check, clamp, min or max|Pass NaN and see which value comes out|std::isfinite first
NUM-07|CWE-1339|rely|T|Floating point used as counter, key, money or for exact equality|Add 0.1 many times|Integers, or a stated tolerance
NUM-08|CWE-681|rely|T|Integer division or overflow happens before the result becomes a wider or real number|Compute one case by hand|Convert one operand first
NUM-09|CWE-682|rely|T|std::chrono durations or clocks mixed: wall clock for a timeout, count() without its unit|Set the clock back during a wait|steady_clock, and duration types up to the last line
NUM-10|CWE-188|run|T|Bit field, enum or struct layout taken as given in messages or registers|Compare on two compilers|Fixed width types, and pack each field by code
NUM-11|CWE-198|run|T|Byte order not converted, or converted twice|Exchange with a machine of the other order|std::endian and std::byteswap in one place
NUM-12|CWE-682|rely|T|Plain numbers carry units, and two of them are mixed|Compute one known case by hand|Unit types, or the unit in each name
CON-01|CWE-362|run|T|Data shared by threads without a lock or atomic|Run both under the thread sanitizer|A lock that belongs to the data, or std::atomic
CON-02|CWE-248|rely|T|std::thread destroyed while still joinable ends the process|Leave by an exception|std::jthread, or join on each path
CON-03|CWE-416|run|T|Detached thread uses objects that are already gone|End the owner first under the thread sanitizer|join, or shared ownership
CON-04|CWE-833|rely|T|Two locks taken in different order|Run both paths at once|One std::scoped_lock with both, or a fixed order
CON-05|CWE-667|run|I|lock_guard without a name, or unique_lock declared as a function: nothing is locked|Inspection. Read the line|Name it, and [[nodiscard]] warnings on
CON-06|CWE-667|rely|T|condition_variable wait without a condition; wakes up without a reason or misses the signal|Signal before the wait|wait with a predicate, and change the state under the lock
CON-07|CWE-609|run|T|Double checked locking or lazy setup without atomic or call_once|Run many threads under the thread sanitizer|Static local variable, or std::call_once
CON-08|CWE-362|run|T|Several atomic operations that have to be one|Run them side by side|compare_exchange, or a lock
CON-09|CWE-820|rely|T|Weak memory order without a proof; works on x86 and fails on Arm|Run on an Arm target, or a model checker|seq_cst, or acquire and release with a comment
CON-10|CWE-667|rely|I|volatile used to share data between threads|Inspection. Read the users|std::atomic
CON-11|CWE-820|run|T|shared_ptr object itself read and written by two threads|Run under the thread sanitizer|std::atomic<std::shared_ptr>, or a lock
CON-12|CWE-833|rely|T|Callback, virtual or outside function called while a lock is held|Let it call back|Copy what it needs, unlock, then call
CON-13|CWE-667|rely|T|Result of std::async thrown away: it waits, so work is not parallel; or a promise nobody fulfills|Measure the time|Keep the future, and one owner of the promise
CON-14|CWE-400|rely|T|Thread for each request, or a queue without a limit|Send many requests|A pool, and a queue with a limit that says what is dropped
CON-15|CWE-828|run|I|Signal handler uses C++ objects, allocation, locks or streams|Inspection. Read the handler|A lock-free atomic flag only
CON-16|CWE-833|rely|T|Recursive or shared lock upgraded or taken again by the same thread|Take that path|Split the function: one part that expects the lock
CON-17|CWE-672|rely|T|Compare and swap sees the same pointer again after it was reused (ABA)|Reuse the address in a test|Counter beside the pointer, or hazard pointers
CON-18|CWE-691|rely|T|Stop request, timeout or cancel is not checked, so the thread never ends|Ask it to stop and measure|std::stop_token, and waits with a limit
CON-19|CWE-667|run|T|Mutex, condition variable or barrier destroyed while a thread still holds or waits on it|End the owner first under the thread sanitizer|Join first
CON-20|CWE-362|run|T|Neighbor bit fields, or vector<bool> elements, changed by two threads|Run under the thread sanitizer|Own variables, or one lock
CON-21|CWE-667|rely|T|notify_one wakes a thread that cannot use the signal, and the right one keeps waiting|Two kinds of waiting threads|notify_all, or one condition variable for each kind
CON-22|CWE-362|run|T|thread_local or static state used by tasks that move between threads (pools, fibers, coroutines)|Move the task to another thread|Pass the state along
IOS-01|CWE-252|rely|T|Stream state not checked after reading, writing or opening|Give an unreadable or cut file|Check the stream, or turn on its exceptions
IOS-02|CWE-835|rely|T|while (!in.eof()) handles the last value twice or never ends|Give a file with bad text|while (in >> value)
IOS-03|CWE-367|run|T|std::filesystem::exists, then open: it can change in between|Swap the file for a link|Open, then ask the open file
IOS-04|CWE-22|run|T|Path from outside opened without keeping it in its folder; joined with / an absolute path replaces the folder|Pass an absolute path and ../|weakly_canonical, then compare with the allowed folder
IOS-05|CWE-732|expose|I|File made by a stream gets the default rights, or shared memory is open to all|Inspection. Read the rights of the file|Set permissions before anything secret is written
IOS-06|CWE-459|rely|T|File written in place; a stop in the middle leaves half of it|Stop the program during the write|New file, flush, then rename
IOS-07|CWE-377|run|T|Temporary file name made by hand or with tmpnam|Create the name first|mkstemp or the function of the system
IOS-08|CWE-252|rely|T|read() and gcount() not compared; missing bytes are used as data|Cut the file short|Use gcount()
IOS-09|CWE-459|rely|T|Stream format state (hex, precision, locale) stays changed and alters later output|Print a number afterward|std::format, or restore the state
IOS-10|CWE-59|run|T|remove_all, copy or recursive iterator follows links out of the folder|Place a link in the folder|Do not follow links, and compare the real path
IOS-11|CWE-758|rely|T|File stream read and written in turn without a seek or flush between|Read back what was written|Seek between them
IOS-12|CWE-775|rely|T|Result of close or flush never looked at; a full disk is not noticed|Fill a small test disk|flush and check before the rename
SER-01|CWE-502|run|T|Object restored from outside data chooses its own class (Boost, Cereal, MFC CArchive, QDataStream)|Send another registered class|Fixed message types, and no pointers in the data
SER-02|CWE-1284|run|T|Length, count or nesting read from the data without a limit|Send the largest count and deep nesting|Compare with the bytes left, before resize or reserve
SER-03|CWE-125|run|T|Struct laid over received bytes with a cast|Send too few bytes at an odd address under the sanitizers|Read field by field, with the bytes left
SER-04|CWE-20|expose|T|Protobuf, FlatBuffers, JSON or CBOR result used without the check that it is complete and in range|Leave a field out and send wrong types|Verifier first, then own range checks
SER-05|CWE-611|run|T|XML reader loads outside entities (Xerces-C++, MSXML, Qt, libxml2)|Document that names a marker file|Turn off entities and DTD
SER-06|CWE-776|rely|T|XML, JSON or archive grows or nests without a limit|Send nested data and a small file that unpacks huge|Limits for depth, size and ratio
SER-07|CWE-436|expose|T|Two parsers read the same message differently: duplicate names, big numbers, comments|Send both forms to both sides|One parser, and refuse what is unclear
SER-08|CWE-908|expose|T|Bytes sent out contain padding or memory that was never set|Search the message for old bytes|Write field by field
SER-09|CWE-354|expose|T|Saved state, recipe or project file loaded without a check that it is whole and from the right source|Change one byte|Checksum for faults, signature for changes on purpose
CMD-01|CWE-78|run|T|Shell command built from text (std::system, popen, boost::process with shell)|Input with a separator that creates a marker file|Start the program with a list of arguments
CMD-02|CWE-426|run|T|Program or library loaded by a name only or a relative path|Put a marker first in the search path|Full path, and checks of the signature
SQL-01|CWE-89|run|T|SQL built with +, std::format or a stream (ODBC, ADO, OCI, SOCI, Qt, MFC)|Input with a quote, on a temporary database|Bound values; pass the statement to the SQL skill
SQL-02|CWE-404|rely|T|Transaction left open when an exception passes|Throw between begin and commit|An object that rolls back in its destructor
CRY-01|CWE-338|expose|T|Secret from std::mt19937, rand or a fixed seed|Seed twice and compare|The random source of the system
CRY-02|CWE-330|expose|I|std::random_device trusted; some old toolchains return the same numbers|Inspection. Run it twice on the target|The random source of the system
CRY-03|CWE-327|expose|I|Weak algorithm or mode (OpenSSL, Crypto++, Botan, CryptoAPI, Qt)|Inspection. Read the call and its use|AES-GCM or ChaCha20-Poly1305, SHA-256 or better, Argon2
CRY-04|CWE-321|expose|I|Key, vector or salt written in the source|Inspection. Read the line|Protected storage, and new random values
CRY-05|CWE-208|expose|T|Secret compared with == or memcmp|Compare work for early and late differences|Constant time compare
CRY-06|CWE-252|expose|T|Result of a cryptographic call ignored, or an exception swallowed|Make it fail|Stop
CRY-07|CWE-323|expose|T|Same nonce or counter used again with the same key|Record nonces over restarts|Counter that survives a restart, or a mode made for it
TLS-01|CWE-295|expose|I|Certificate check off (Boost.Asio verify_none, Qt ignoreSslErrors, libcurl, OpenSSL, WinHTTP)|Inspection. Confirm with a self-signed server|Check it, with the right CA
TLS-02|CWE-297|expose|I|Host name not checked|Inspection. Confirm with a certificate of another name|host_name_verification, SSL_set1_host
TLS-03|CWE-327|expose|I|Old protocol version allowed|Inspection. Confirm with an old client|TLS 1.2 or newer
SEC-01|CWE-798|expose|I|Password, key or token written in the source, resource file or project|Inspection. Read the line|Replace the secret, then load it from protected storage
SEC-02|CWE-798|run|I|Built-in account or back door|Inspection. Read the comparison|Remove it
SEC-03|CWE-522|expose|I|Password in plain text in registry, INI, XML or settings file|Inspection. Read the storage code|DPAPI, keychain or a secret store
NET-01|CWE-319|expose|I|Clear text protocol|Inspection. Read the address|A protected version or conduit
NET-02|CWE-1327|expose|I|Service listens on every interface|Inspection. Read the bind|The interface that needs it
NET-03|CWE-130|run|T|Partial read or write not handled (read_some, async_read_some, recv)|Send in small pieces|Read until complete, with a limit
NET-04|CWE-400|rely|T|No time limit or no limit on connections|Connect and stay silent|A timer on each connection, and a limit
NET-05|CWE-416|run|T|Buffer or session freed while an asynchronous operation still uses it|Close during the read under the address sanitizer|shared_ptr held by the handler
NET-06|CWE-1284|run|T|Size, type or index from a message used unchecked|Largest value, zero and unknown type|Compare with what arrived
NET-07|CWE-294|expose|T|Message can be recorded and sent again|Send the same one twice|Counter or time inside of the signed part
WIN-01|CWE-911|run|T|COM reference counted wrong: missing or extra AddRef or Release|Count under the page heap or address sanitizer|CComPtr, com_ptr or ComPtr, and no Release by hand
WIN-02|CWE-843|run|T|COM pointer cast instead of asked with QueryInterface|Pass another object|QueryInterface, and check the HRESULT
WIN-03|CWE-253|rely|I|HRESULT tested like a bool, or S_FALSE taken as success|Inspection. Read the test|SUCCEEDED, FAILED, or the exact value
WIN-04|CWE-762|run|T|BSTR, VARIANT or SAFEARRAY released with the wrong function or by two owners|Run under the page heap|CComBSTR, _variant_t, and one owner
WIN-05|CWE-843|run|T|VARIANT used without looking at vt|Send another type|Check vt, or VariantChangeType
WIN-06|CWE-662|rely|T|COM object used from another apartment without marshaling|Call from a second thread|Marshal, or an agile reference
WIN-07|CWE-284|expose|I|DCOM or COM server open to everyone, or without authentication (OPC DA)|Inspection. Read CoInitializeSecurity and the registry|Named accounts, packet integrity or privacy
WIN-08|CWE-749|expose|I|ActiveX control marked safe for scripting reaches files, commands or the process|Inspection. Read its interfaces|Remove the mark, or the function
WIN-09|CWE-248|run|T|Exception leaves a COM method, window procedure or callback|Throw inside|Catch, and return an HRESULT
WIN-10|CWE-843|run|I|ATL persistence and OleLoadFromStream accept classes from outside (ATL 7.1 and older)|Inspection. Read the version and the macros|Newer ATL, rebuild, and limit the classes
WIN-11|CWE-787|run|T|MFC CString::GetBuffer without ReleaseBuffer, or with too little room|Write to the end under the page heap|CStringA::Preallocate forms, or std::string
WIN-12|CWE-704|run|I|MFC message map handler with the wrong signature|Inspection. Compare with the macro|static_cast is checked by newer MFC; correct the signature
WIN-13|CWE-805|run|T|Size in bytes given where characters are expected, or TCHAR code built both ways|Text that fills the buffer in the Unicode build|std::size
WIN-14|CWE-426|run|I|DLL or COM server loaded from a folder that others can write|Inspection. Read the path and its rights|Full path, SetDefaultDllDirectories, and signature check
WIN-15|CWE-755|rely|I|__try catches access violations and goes on, or C++ cleanup is skipped (/EHsc)|Inspection. Read the handler and the build|Let it stop, and record it
WIN-16|CWE-284|expose|I|Named pipe, shared memory, mutex or service open to everyone|Inspection. Read the access list|An access list with the accounts that need it
WIN-17|CWE-664|rely|I|WinRT or C++/CLI border: pin, GC handle or finalizer used wrongly|Inspection. Read the border|SafeHandle, pin_ptr for the call only
WIN-18|CWE-404|rely|T|HANDLE, GDI object or window leaks|Count handles over many runs|unique_handle, CAutoPtr or wil
MAC-01|CWE-306|expose|T|XPC or Mach service in C++ accepts every client|Connect from another program on a test Mac|Code signing requirement for the peer
MAC-02|CWE-782|run|T|IOKit or DriverKit user client checks no size or index|Send wrong sizes on a test Mac|Dispatch table with sizes, and checks in each method
MAC-03|CWE-911|run|I|Objective-C++ border: ARC and C++ owners disagree|Inspection. Read the bridge casts|One owner on each side
QTF-01|CWE-416|run|T|QObject deleted while a signal, timer or queued call still points at it|Delete it, then run the event loop|deleteLater, and a context object in each connect
QTF-02|CWE-415|run|T|QObject with a parent also owned by a smart pointer or the stack|Let both go under the address sanitizer|One owner
QTF-03|CWE-662|rely|T|Widget or QObject used from another thread, or a direct connection across threads|Run it under the thread sanitizer|Queued connection
QTF-04|CWE-94|run|T|QML, JavaScript or a plug-in loaded from the network or a writable folder|Change the file|Built-in resources, and a signature check
QTF-05|CWE-79|expose|T|Text from outside shown as rich text in a widget or web view|Send markup that loads a marker|setTextFormat(Qt::PlainText), and escape
QTF-06|CWE-749|expose|I|Object given to QML or a web channel offers more than the page needs|Inspection. Read its invokable functions|A small object for the page
QTF-07|CWE-476|rely|T|qobject_cast, sender() or QPointer used without a check|Delete the sender|Check it
LIB-01|CWE-628|rely|T|Library precondition broken (Boost, Eigen, OpenCV, POCO, ACE, protobuf)|Run its debug checks|Follow its manual, and keep the checks on in tests
LIB-02|CWE-416|run|T|Eigen or expression template kept with auto, or fixed size type not aligned|Run under the address sanitizer|eval(), and aligned storage
LIB-03|CWE-248|rely|I|Library reports errors by its own hook that ends the process|Inspection. Read its setup|Own hook that reaches the safe state
EMB-01|CWE-1325|rely|T|Heap used while the device runs: new, containers, std::function, exceptions|Count allocations after start|Fixed storage, pmr on a fixed buffer, or allocate once at start
EMB-02|CWE-908|rely|T|Global constructors run before clocks, memory or the RTOS are ready, or never run|Read the start code and the init list|Set up by a function call in a known order
EMB-03|CWE-833|rely|T|Local static with a guard in an interrupt or before the scheduler, or guards turned off (-fno-threadsafe-statics)|Call it from two tasks|Set up before the tasks start
EMB-04|CWE-662|rely|I|Interrupt handler calls C++ code that allocates, locks, throws or blocks|Inspection. Read the handler|Flag or queue only
EMB-05|CWE-758|run|I|Register reached through a reference or bit field that is not volatile, or with several accesses where one is meant|Inspection. Read the generated code|One volatile access; std::atomic is not for registers
EMB-06|CWE-835|rely|T|Waits for hardware without a time limit|Stand-in that never answers|Limit, then an error
EMB-07|CWE-121|run|T|Deep templates, recursion or large objects on a small task stack|Measure the highest stack use|Static storage, or a larger stack with a reserve
EMB-08|CWE-1191|expose|I|Debug port or read protection open, watchdog off|Inspection. Read the settings|Closed for production
EMB-09|CWE-494|run|I|Update without a signature or against an old version|Inspection. Offer a changed image to the function|Signature, and a counter for versions
EMB-10|CWE-733|rely|I|Pure virtual, terminate, new and assert handlers of the device are missing or loop forever|Inspection. Read each handler|Each one brings the outputs to the safe state
EMB-11|CWE-1322|rely|T|Virtual calls, exceptions or type information in a loop with a time limit, never measured|Measure the longest time on the target|Measured limit, or a simpler path
EMB-12|CWE-664|rely|I|C++ wrapper of an RTOS object copied, or destroyed while a task waits on it|Inspection. Read the wrapper|No copies, and stop the users first
SAF-01|CWE-636|run|T|Exception, terminate or failed contract does not bring outputs to the safe state|Cause it with stand-ins for the outputs|One handler that does it, tested
SAF-02|CWE-1284|run|T|Sensor value drives an output without a plausibility check|Lowest, highest, stuck and jumping value|Range, rate and age, then the safe state
SAF-03|CWE-754|run|T|NaN, infinity or an empty optional reaches a limit or an output|Pass each one|isfinite and has_value first; bad means fault
SAF-04|CWE-353|run|T|Command to an output without an integrity check|Change one bit|CRC against faults, and a MAC against people
SAF-05|CWE-672|run|T|Old or bad quality value still used|Stop the updates|Age and quality checked before use
SAF-06|CWE-682|run|T|Units or scaling mixed on the way to an output|One known case by hand|Unit types
SAF-07|CWE-754|rely|I|Watchdog fed from a timer, interrupt or by itself|Inspection. Stop the main loop in a test|Fed only when each task has reported
SAF-08|CWE-693|expose|I|Interlock, limit or alarm can be bypassed in code|Inspection. Who, how long, who is told|Permission, time limit, alarm and record
SAF-09|CWE-691|rely|T|Control loop drifts or misses its time, and nobody notices|Slow work in the loop|Fixed next time, and report each miss
SAF-10|CWE-665|run|T|Restart, reconnect or a new object sets outputs or limits to a default nobody asked for|Restart in each state|Defined start state, and a person confirms
SAF-11|CWE-693|expose|I|Normal code can change data or timing of the safety part in the same program|Inspection. Read memory and task borders|Separation by memory protection, partition or device
SAF-12|CWE-665|rely|I|Class with a safety task can be made, copied or used in a state that is not complete|Inspection. Read its constructors|Only a complete object can exist
SAF-13|CWE-1068|rely|I|Contract, assert or check is on in tests and off in the shipped build|Inspection. Compare both builds|Ship what was tested, and record the setting
ACC-01|CWE-306|run|T|Function that changes the device can be reached without a login|Send it without one|Check who and what, in one place
ACC-02|CWE-863|run|T|Rights checked in the window or client only, not in the server or object|Call the function directly|Check where the action happens
ACC-03|CWE-307|expose|T|No limit on login attempts|Send many wrong ones|Limit and record
ACC-04|CWE-862|run|I|Friend, public setter or debug interface goes around the check|Inspection. Read who calls it|Private, with one checked way in
CTL-01|CWE-248|run|I|C++ module in a PLC or motion runtime (TwinCAT, PLCnext, CODESYS, ctrlX) throws, allocates or blocks in its cycle|Inspection. Read the cyclic function|Work in another task, and a fixed time
CTL-02|CWE-362|run|I|Data shared with IEC 61131-3 tasks without the exchange of the platform; values from two cycles are mixed|Inspection. Read the shared area|Ports or the copy function of the platform
CTL-03|CWE-188|run|T|C++ struct and PLC data type differ in size, order or alignment|Compare size and offsets of each field|static_assert on each, and one source for both
CTL-04|CWE-1104|rely|I|Module built for another runtime version, or not signed as the platform asks|Inspection. Read the version and signature|Rebuild for each version, and sign
CTL-05|CWE-749|run|I|Function block, method or service opened to the network by the platform without rights|Inspection. Read what it publishes|Turn it off, or add rights
CTL-06|CWE-1068|rely|I|Generated code (Simulink, SCADE, Qt, IDL) changed by hand, or not from the model that is approved|Inspection. Generate again and compare|Change the model
CTL-07|CWE-306|run|T|ROS 2 or DDS node accepts commands from every participant|Publish from another node|SROS 2 or DDS Security, and limits in the node
CTL-08|CWE-754|run|T|Driver of an HMI, SCADA or gateway shows the last value as good after an error|Cut the connection|Quality and time with each value
AIR-01|CWE-502|run|T|Model file, shape or tensor size used without a check (inference engines, custom operators)|Change the sizes in a copy of a model|Check sizes against the data before use
AIR-02|CWE-787|run|T|Custom operator or GPU kernel writes past its tensor|Smallest and odd shapes under the sanitizers|Check shapes at the start
AIR-03|CWE-362|rely|T|Host and GPU use the same memory without waiting (CUDA, SYCL, OpenCL)|Run many times and compare|Wait or events, and one owner
AIR-04|CWE-754|run|T|Result of a model goes to control without range, age and a fallback|Feed noise and no input|Limits outside of the model, and a safe value
AIR-05|CWE-426|run|I|Plug-in, delegate or provider loaded from a path that others can write|Inspection. Read the path|Full path and signature
KRN-01|CWE-782|run|I|Driver in C++: control code without rights or size checks|Inspection. Read each code|Rights for each code, and buffered method
KRN-02|CWE-248|run|I|Exception, global constructor or type information used in a kernel where they do not work|Inspection. Read the build and the start code|Kernel subset of C++
KRN-03|CWE-367|run|I|User memory read twice, or a user pointer kept|Inspection. Read the handler|Copy once
KRN-04|CWE-662|run|I|Object with a destructor lives over a change of interrupt level or a held spin lock|Inspection. Read its scope|Release in order, before the level changes
FFI-01|CWE-20|run|T|extern "C" function trusts pointer, length or handle from Python, Java, .NET, Node or a PLC|Call it with wrong sizes and an old handle|Check at the border
FFI-02|CWE-248|run|T|Exception leaves a function called by another language|Throw inside|Catch all, and return an error
FFI-03|CWE-911|run|T|Reference count or lock of the other runtime wrong (pybind11, JNI, N-API)|Call it from many threads and count|The holder types of the library
FFI-04|CWE-416|run|T|Buffer of the other language kept after the call|Release it there, then use it|Copy, or hold a reference
FFI-05|CWE-762|run|T|std::string, vector or exception passed between modules built differently|Build both ways and call|C types at the border
ABI-01|CWE-1103|run|I|Objects, libraries or plug-ins built with different compilers, standards, _GLIBCXX_USE_CXX11_ABI, runtime or iterator debug level|Inspection. Read the symbols and build notes|One toolchain and one set of options
ABI-02|CWE-758|run|I|Option changes the layout of types and is not the same in all parts (packing, -fshort-enums, NDEBUG members)|Inspection. Compare the builds|One place for such options
ABI-03|CWE-1103|rely|I|Public class of a library changed: new member, virtual function or order, and old programs still load it|Inspection. Compare with an ABI tool|New version name, or pointer to implementation
ABI-04|CWE-1395|rely|I|Program ships its own old C++ runtime (libstdc++, VC redistributable)|Inspection. Read its files|The supported runtime
BLD-01|CWE-693|expose|I|Protections off: stack protector, /GS, FORTIFY, position independent, RELRO, DEP, ASLR|Inspection. Read the build and the compiled file|The full set for the compiler
BLD-02|CWE-693|expose|I|Standard library checks off (_GLIBCXX_ASSERTIONS, _LIBCPP_HARDENING_MODE, _ITERATOR_DEBUG_LEVEL, _MSVC_STL_HARDENING)|Inspection. Read the build|Fast mode in production, after a time test
BLD-03|CWE-693|expose|I|Control flow protection off (CFI, CET, /guard:cf, BTI and PAC), so a changed virtual table is followed|Inspection. Read the compiled file|Turn on what the processor offers
BLD-04|CWE-1127|rely|I|Warnings off: -Wall -Wextra -Wconversion -Wnon-virtual-dtor -Wold-style-cast, or /W4|Inspection. Read the build|Turn on, and correct the code
BLD-05|CWE-733|rely|I|-ffast-math, /fp:fast, -fpermissive, /permissive or -fno-strict-aliasing without a reason|Inspection. Read the build|Remove, or limit to one file
BLD-06|CWE-489|expose|I|Debug build, test sanitizer or debug iterators shipped|Inspection. Read the compiled file|Release build
BLD-07|CWE-494|expose|I|CMake FetchContent, ExternalProject, Conan, vcpkg or submodule without a fixed version and hash|Inspection. Read the files|Commit or version, and hash
BLD-08|CWE-1395|run|I|Third-party part with known weaknesses, or header-only library copied in without a version|Inspection. Look up the version|Update, or record the limit of the risk
BLD-09|CWE-427|run|I|Custom build step, plug-in or toolchain file runs code from the project or a writable folder|Inspection. Read the steps|Fixed tools with fixed paths
BLD-10|CWE-1059|rely|I|Build cannot be repeated: no fixed compiler, options, standard or list of parts (SBOM)|Inspection. Build twice and compare|Record all of them
BLD-11|CWE-758|rely|I|C++20 module, header unit or precompiled header built with other options or old|Inspection. Read the build graph|Build them with the same options
BLD-12|CWE-1127|rely|I|Standard not set, so each compiler takes its own default|Inspection. Read the build|Set it, without extensions
DIS-01|CWE-497|expose|I|Type names, symbols, debug files or paths shipped|Inspection. Read the compiled file|Strip, and keep symbols inside
DIS-02|CWE-532|expose|I|Secret or personal data in a log, trace or exception|Inspection. Read the arguments|Leave it out
DIS-03|CWE-489|expose|I|Debug menu, test hook or hidden switch turns off a check|Inspection. Read the condition|Not in production source
DIS-04|CWE-511|expose|I|Behavior changes on a date, counter or random value|Inspection. Ask who put it there|Remove or document
DIS-05|CWE-528|expose|I|Memory dump or crash report sent or kept where others can read it|Inspection. Read the settings|Protected folder, and ask before sending
QLT-01|CWE-1121|rely|I|Function has too many paths to test well|Inspection. Read the count|Split by task
QLT-02|CWE-1074|rely|I|Class tree too deep, or one class does too much|Inspection. Read the numbers|Composition, and smaller classes
QLT-03|CWE-561|rely|I|Code that never runs, or a result that nobody uses|Inspection. Search for the name|Remove, or add the missing call
QLT-04|CWE-1076|rely|I|Public function, class or template without a test|Inspection. Read the coverage|Normal, limit and wrong input
QLT-05|CWE-546|rely|I|Note says that work or a fix is missing|Inspection. Read the note|Finish, or put it on the POA&M
QLT-06|CWE-1041|rely|I|Same code copied, and only one copy was corrected|Inspection. Compare them|One function
QLT-07|CWE-1047|rely|I|Headers or modules depend on each other in a circle|Inspection. Read the includes|Split the interface
QLT-08|CWE-478|rely|T|switch over an enum or variant misses a value|Add a value and build with -Wswitch-enum|Handle each one, and default for outside data
QLT-09|CWE-481|rely|I|Assignment in a condition, stray semicolon, missing braces or missing break|Inspection. Read the line|Correct it, and turn on the warnings
QLT-10|CWE-683|rely|T|Two parameters of the same type can be swapped, and somewhere are|Call with different values|Own types for each, or a struct with names
TCH-01|CWE-1104|rely|I|Compiler of an embedded, RTOS or plant toolchain out of support, or its known defects never read|Inspection. Read the version|Supported version, or a list of defects that apply
TCH-02|CWE-1127|rely|I|Embedded C++, Extended Embedded C++ or a partial library: features are missing or act differently|Inspection. Read the options|Know the list, and test on the target
TCH-03|CWE-1127|rely|I|Message turned off in a project or pragma|Inspection. Read which one|Turn on, or give a reason
OLD-01|CWE-477|rely|I|std::auto_ptr: copying takes the object away. Removed in C++17|Inspection. Read each copy|std::unique_ptr
OLD-02|CWE-477|rely|I|Removed parts still used: random_shuffle, bind1st, mem_fun, unary_function, trigraphs, register, bool++|Inspection. Read the line|Their replacements
OLD-03|CWE-477|rely|I|Parts from before the 1998 standard: iostream.h, for-scope leak, implicit int, no namespace std|Inspection. Build with a strict standard|Standard headers and scopes
OLD-04|CWE-477|rely|I|Deprecated or removed in C++20, C++23 or later: volatile compound operations, std::result_of, aligned_storage, codecvt, strstream|Inspection. Build with the newer standard|The replacement in the note
OLD-05|CWE-733|rely|T|Same code means something else in a newer standard: u8 text, comparison rewriting, char8_t, noexcept in types, order of evaluation, range-for lifetime|Build and test with both|Decide, and write the test
OLD-06|CWE-1104|rely|I|Compiler without support: Visual C++ 6 to 2015, Borland, C++Builder, Watcom, Sun, aCC, MIPSpro, GCC, Clang|Inspection. Read the build or the compiled file|Supported one after a full test, or a recorded plan
OLD-07|CWE-1104|rely|I|Library or class library without support: OWL, old MFC and ATL, VCL, RogueWave, STLport, ObjectSpace, CORBA ORBs, Motif wrappers, Qt 3 to 5|Inspection. Read the version|Supported one, or limit its reach
OLD-08|CWE-1395|run|I|C++ library with known weaknesses|Inspection. Look up the version|Update, or record what limits it
OLD-09|CWE-1104|rely|I|Built for a system without support: Windows CE, XP, 7, old Linux, old RTOS|Inspection. Read the build|Supported one, or protect it and plan its end
OLD-10|CWE-190|rely|T|time_t, CTime, COleDateTime or chrono stored in 32 bits; ends in 2038|Run with a date after 19 January 2038|64 bits in memory, files and messages
OLD-11|CWE-477|rely|I|Old casts, NULL, raw owning pointers and macros in code that is still changed|Inspection. Read what changes|Modernize what you touch, with tests; not all at once
OLD-12|CWE-1104|rely|I|Feature of a draft or technical specification used in a product (std::experimental, C++26 contracts and reflection)|Inspection. Read the build|Wait for the published standard, or record the compiler it is tied to
OLD-13|CWE-1068|rely|T|Contract settings differ between files, or a check with a side effect is skipped (C++26 draft)|Build with each setting|One setting, and conditions without effect
ANA-01|CWE-710|rely|T|Defect reported by a compiler or analyzer (GCC, Clang, clang-tidy, MSVC, others by SARIF)|Read it, then test it|Correct the code, not the message
ANA-02|CWE-119|run|T|Memory error reported by a sanitizer, Valgrind or page heap in your own tests|Run it again alone|As the matching check says
"""
FROM_C = """
MEM-01|CWE-242|run|T|gets() reads without any limit|Send more bytes than the buffer holds|fgets with the buffer size, and handle a line that did not fit
MEM-02|CWE-120|run|T|String copied into a fixed buffer without a limit (strcpy, stpcpy, wcscpy)|Pass a string one byte longer than the buffer|Check the length first and refuse, or snprintf and check its result
MEM-03|CWE-120|run|T|String appended without a limit (strcat, wcscat)|Call with inputs whose total is longer than the buffer|Track the space left, and refuse what does not fit
MEM-04|CWE-120|run|T|sprintf writes variable text without a limit|Pass a value longer than the buffer|snprintf with the buffer size, and treat a cut result as an error
MEM-05|CWE-120|run|T|scanf reads a string without a width|Type a word longer than the buffer|Give a width one smaller than the buffer, or fgets and parse
MEM-06|CWE-787|run|T|Copy length is not compared with the size of the destination|Call with a length larger than the destination|Compare with the destination size before copying, and refuse
MEM-07|CWE-193|run|T|strncat given the whole buffer size instead of the space left|Fill the buffer, then append|sizeof buf - strlen(buf) - 1
MEM-08|CWE-170|run|T|strncpy result may have no terminator|Pass a source exactly as long as the buffer|Set the last byte to zero, or use snprintf
MEM-09|CWE-467|run|T|sizeof of a pointer used as the size of what it points to|Check how many bytes are copied or cleared|sizeof *ptr times the count, or pass the size in
MEM-10|CWE-789|run|T|Stack space sized by a variable (alloca or variable length array)|Call with a very large and a negative size|A fixed maximum, or malloc with a checked size
MEM-12|CWE-416|run|T|Memory used after it was freed|Run the path under the address sanitizer|Set the pointer to NULL after free, and end the use before it
MEM-13|CWE-415|run|T|Memory freed twice|Run both frees under the address sanitizer|One owner and one free; set the pointer to NULL
MEM-14|CWE-590|run|T|free() called on memory that was not allocated|Run the path under the address sanitizer|Remove the free, or allocate the memory
MEM-15|CWE-401|rely|T|realloc result written over the only pointer; the memory is lost if it fails|Make realloc fail and look for the leak|Keep the result in a second pointer and check it first
MEM-16|CWE-690|rely|T|Allocation result used without a check for NULL|Make the allocation fail|Check for NULL and return an error
MEM-17|CWE-131|run|T|Space for a string without room for the terminator|Copy a string that fills it, under the address sanitizer|strlen(s) + 1
MEM-18|CWE-680|run|T|Allocation size multiplied without an overflow check|Pass a count that makes the product wrap|calloc(count, size), or compare count with SIZE_MAX / size
MEM-19|CWE-131|run|T|Allocated the size of a pointer, not of the object|Fill the object under the address sanitizer|malloc(sizeof *ptr)
MEM-21|CWE-193|run|T|Loop runs one element past the end of the array|Run the loop under the address sanitizer|Use < with the number of elements
MEM-22|CWE-687|expose|T|memset arguments swapped: the length is zero|Look at the memory after the call|memset(ptr, value, size)
MEM-24|CWE-787|run|T|snprintf result used as a position or length; it can be larger than the buffer|Pass text longer than the buffer|Compare the result with the buffer size first; negative means failure
MEM-25|CWE-193|run|T|Terminator written one byte past the end after a full read|Send exactly the buffer size|Read sizeof buf - 1 bytes
MEM-26|CWE-170|run|T|Received bytes used as a string without a terminator|Send a full buffer with no zero byte|Terminate after the received length, or use length based functions
MEM-27|CWE-468|run|T|Pointer moved by a sizeof amount, so it is scaled twice|Compare the address with the expected one|ptr + 1, or cast to a byte pointer first
MEM-28|CWE-805|run|T|Copy limit is the size of the source, not of the destination|Fill the source completely|Use the size of the destination
MEM-29|CWE-401|rely|T|Early return leaves allocated memory behind|Take the error path under the leak checker|One exit that frees everything
MEM-30|CWE-125|run|T|Fields read from a message before its length is checked|Send a message shorter than the fields it should hold|Check the received length before the first read
MEM-31|CWE-787|run|T|Sizes fixed in the source show that the write does not fit|Run the call under the address sanitizer|Make the buffer large enough, or copy only what fits
MEM-33|CWE-476|rely|T|Pointer used where it is known to be NULL, or before it is checked for NULL|Call with NULL|Check first, then use
MEM-34|CWE-401|rely|T|Allocated memory is never released in this function or handed on|Run it many times under the leak checker|Free it on every path, or document who does
MEM-35|CWE-126|run|T|Sizes fixed in the source show that the read goes past the end|Run the call under the address sanitizer|Read only what the source holds
INT-01|CWE-20|expose|T|atoi or a similar function hides bad and out of range numbers|Pass text, an empty string and a very large number|strtol with errno, end pointer and range checks
INT-05|CWE-570|expose|I|Unsigned value compared with less than zero; the check can never be true|Read the types|Compare before the subtraction or conversion
INT-06|CWE-835|rely|T|Countdown loop on an unsigned variable never ends|Run it with a time limit|while (i-- > 0)
INT-08|CWE-704|rely|T|Character function called with plain char; negative values read outside its table|Pass bytes above 127|Cast to unsigned char
INT-09|CWE-197|rely|T|getchar or fgetc result kept in a char, so end of file and byte 255 look the same|Read a file with byte 255 in it|Keep it in an int
FMT-01|CWE-134|run|T|Format string comes from a variable|Pass %x and %s sequences in a test process|printf("%s", text)
FMT-02|CWE-134|run|T|Log message comes from a variable and is used as a format|Pass %x sequences|syslog(level, "%s", text)
FMT-03|CWE-685|run|I|Number of values does not match the format string|Count them|Match them, and turn on -Wformat=2
FMT-04|CWE-134|expose|I|%n writes to memory through a format string|Read the format|Use the return value of printf
FIL-07|CWE-243|expose|I|chroot without chdir leaves a way out|Read the calls that follow|chdir("/") at once, then drop privileges
PRV-01|CWE-273|run|T|Result of dropping privileges is ignored|Make setuid fail and see that the program goes on|Check the result and stop
PRV-02|CWE-696|run|I|User changed before the groups, so group rights stay|Read the order|setgroups, setgid, then setuid, each checked
PRV-03|CWE-807|run|T|Environment variable trusted for a path, command or size|Set the variable to a hostile value|secure_getenv, then check it like any input
PRV-05|CWE-807|expose|I|getlogin or cuserid used to decide who the user is|Read the line|getpwuid(geteuid())
CRY-04|CWE-14|expose|T|Secret cleared with memset just before it goes out of use; the compiler may remove it|Look for the call in the optimized code|explicit_bzero, memset_s or OPENSSL_cleanse
CRY-07|CWE-326|expose|I|Key too short|Read the size|RSA 3072 or more, or a current elliptic curve
NET-05|CWE-477|rely|I|Obsolete address function (gethostbyname, inet_addr, inet_ntoa)|Read the call|getaddrinfo, inet_pton and inet_ntop
CON-02|CWE-364|rely|I|Signal handler changes a variable that is not volatile sig_atomic_t|Read the declaration|volatile sig_atomic_t, or a lock-free atomic
CON-03|CWE-667|rely|T|Return while a lock is still held|Take that path, then try the lock with a time limit|One exit that unlocks
CON-04|CWE-663|rely|T|Function with hidden shared state used in threaded code (strtok, localtime and others)|Two threads at the same time under the thread sanitizer|The _r version
CON-05|CWE-362|run|I|Variable shared with an interrupt is not volatile or atomic|Read the declaration and both users|volatile for single reads, and a critical section for anything longer
CON-07|CWE-662|rely|I|RTOS call without FromISR inside an interrupt handler|Read the handler|The FromISR version, then portYIELD_FROM_ISR
CON-09|CWE-252|rely|I|Thread or lock call result ignored|Read the line|Check it and handle the failure
ERR-02|CWE-476|rely|T|Result used as a pointer without a check for NULL|Make the call fail|Check for NULL before use
ERR-04|CWE-670|rely|I|assert with a side effect; the work disappears in release builds|Read the line|Do the work first, then assert the result
ERR-06|CWE-252|rely|T|strtol result used without checking errno or the end pointer|Pass text and a very large number|Set errno to 0, check it, and check the end pointer
ERR-07|CWE-253|rely|T|Result compared with a value the call never returns, so a failure is not seen|Make the call fail|Compare with the value the manual gives for failure
LOG-07|CWE-783|expose|I|& or \\\\| mixed with a comparison without brackets|Read the precedence|if ((flags & MASK) == VALUE)
LOG-08|CWE-597|expose|I|Strings compared with == compare addresses|Read the line|strcmp
LOG-09|CWE-783|rely|I|Macro arguments or result without brackets|Expand it with a + b|Brackets around each argument and the whole result
LOG-10|CWE-561|rely|I|Code after return, break or goto can never run|Read the block|Remove it, or fix the condition
LOG-11|CWE-480|expose|I|! applies to one side only, not to the whole comparison|Read the precedence|if (!(a & b)), or a != b
LOG-12|CWE-670|rely|I|Macro with several statements breaks under if|Expand it under an if without braces|do { ... } while (0)
RES-01|CWE-775|rely|T|File, socket or handle opened and never closed in this function|Count open files over many calls|Close it on every path
RES-02|CWE-674|expose|T|Function calls itself with no limit on depth|Input nested far deeper than normal|A depth limit, or a loop
UND-02|CWE-758|rely|T|String literal changed through a pointer|Run the path|A char array
UND-03|CWE-758|rely|I|Overflow check that relies on overflow; the compiler may remove it|Look at the optimized code|Compare before the arithmetic
EMB-06|CWE-121|expose|I|RTOS stack overflow check or assert turned off|Read the configuration|configCHECK_FOR_STACK_OVERFLOW 2, and an assert that reaches a safe state
KRN-01|CWE-252|run|T|Result of copy_from_user or copy_to_user ignored|Pass a bad address in a test machine|Return -EFAULT
KRN-04|CWE-908|expose|T|Structure copied to user space without clearing it first|Look for old bytes in the padding|memset first, or zero the allocation
FFI-02|CWE-476|rely|T|Result from the other language's runtime used without a check|Make the call fail|Check for NULL or a pending exception
DIS-01|CWE-497|expose|I|Memory address or internal detail printed or logged|Read the format|Leave it out
BLD-07|CWE-426|expose|I|Library search path is relative or writable by others|Read the RPATH or RUNPATH|Remove it, or use a full protected path
BLD-08|CWE-477|expose|I|Compiled file calls functions that cannot be used safely|Read its imports|Rebuild from source with safe calls
SAF-08|CWE-667|rely|T|Lock without priority inheritance in code that uses priorities|Hold the lock in a low priority task while a high priority task waits|A mutex with priority inheritance, not a binary semaphore
QLT-02|CWE-1124|rely|I|Blocks nested more than five deep|Read the line|Return early, or move inner blocks to functions
QLT-04|CWE-563|rely|I|Result is stored but never used|Read what should happen with it|Use it, or remove it
WIN-01|CWE-428|run|T|CreateProcess without a program name, so a path with a space can start another program|Put a marker program at the first part of the path on a test machine|Pass the full path as the first argument, and quote the command line
WIN-02|CWE-78|run|T|Program or document opened from variable text (ShellExecute, WinExec)|Pass a name that starts a harmless marker program|A fixed program with checked arguments
WIN-05|CWE-273|run|T|Result of an impersonation call ignored, so work continues with the service's rights|Make the call fail and see which account does the work|Stop when it fails, and check RevertToSelf too
WIN-06|CWE-170|run|T|Registry text used without making sure it ends|Store a value with no terminator|RegGetValue with RRF_RT_REG_SZ, or add the terminator
WIN-07|CWE-253|rely|T|CreateFile result compared with NULL, but failure is INVALID_HANDLE_VALUE|Open a file that does not exist|Compare with INVALID_HANDLE_VALUE
WIN-08|CWE-693|expose|I|Memory that can be written and run at the same time|Read the flags|Write first, then change it to read and run only
WIN-09|CWE-477|expose|I|Old Windows cryptography interface|Read the call|The CNG functions, such as BCryptGenRandom
WIN-10|CWE-250|expose|I|Handle asks for every right|Read what the handle is used for|Ask only for the rights that are used
WIN-13|CWE-403|expose|T|Child program inherits every open handle|List the handles in the child|FALSE, or a list of the handles it needs
WIN-14|CWE-477|expose|I|Obsolete Windows function that hides errors or has no limit|Read the call|The replacement in the note
MAC-01|CWE-250|run|I|AuthorizationExecuteWithPrivileges runs a program as root without checking it|Read the call|A signed helper installed with SMAppService
MAC-02|CWE-295|run|T|Certificate check in Secure Transport or Security framework turned off or ignored|Connect to a local server with a wrong certificate|Use SecTrustEvaluateWithError and stop when it fails
MAC-04|CWE-252|expose|T|Result of SecRandomCopyBytes ignored|Make it fail and look at the key|Stop when it is not errSecSuccess
MAC-05|CWE-476|rely|T|CFStringGetCStringPtr can return NULL and is used at once|Pass text with characters outside ASCII|Fall back to CFStringGetCString and check it
MAC-06|CWE-477|expose|I|Deprecated Apple function|Read the call|The replacement in the note
MAC-07|CWE-693|expose|I|Entitlement removes a protection of macOS|Read the file|Remove it, or record why it is needed
MAC-08|CWE-522|expose|I|Keychain item readable while the device is locked|Read the attribute|kSecAttrAccessibleWhenUnlockedThisDeviceOnly, or after first unlock if it must run in the background
OLD-02|CWE-477|rely|I|Obsolete function (bcopy, bzero, index, ftime, usleep and others)|Read the call|The current standard function
"""
# The C detectors run on C++ code, too. Where a C++ check covers the same mistake, the finding gets that name, so that it is listed once.
SAME = dict(x.split("=") for x in """
MEM-11=LIF-01 MEM-20=ITR-05 MEM-23=UND-06 MEM-32=UND-06 INT-02=NUM-02 INT-03=NUM-04 INT-04=NUM-01 INT-07=NUM-05 INT-10=NUM-02 INT-11=NUM-11 INT-12=NUM-07 INT-13=NUM-03 INT-14=NUM-03 CMD-01=CMD-01 CMD-02=CMD-01 CMD-03=CMD-02
PRV-04=CMD-02 SQL-01=SQL-01 SQL-02=SER-05 FIL-01=IOS-03 FIL-02=IOS-07 FIL-03=IOS-07 FIL-04=IOS-05 FIL-05=IOS-04 FIL-06=IOS-05 CRY-01=CRY-01 CRY-02=CRY-03 CRY-03=CRY-05 CRY-05=CRY-04 CRY-06=CRY-06 TLS-01=TLS-01 TLS-02=TLS-01
TLS-06=TLS-01 TLS-07=TLS-01 TLS-03=TLS-02 TLS-05=TLS-02 TLS-04=TLS-03 SEC-01=SEC-01 SEC-02=SEC-02 NET-01=NET-01 NET-02=NET-02 NET-03=NET-03 NET-04=NET-04 NET-06=NET-06 CON-01=CON-15 CON-06=EMB-04 CON-08=CON-10 EMB-07=EMB-04
ERR-01=EXC-10 ERR-03=EXC-13 ERR-05=EXC-04 LOG-01=QLT-09 LOG-02=QLT-09 LOG-03=QLT-09 LOG-04=QLT-09 LOG-05=QLT-09 LOG-06=QLT-08 RES-03=SER-02 RES-04=SER-02 UND-01=UND-04 EMB-01=EMB-05 EMB-02=EMB-06 EMB-03=EMB-08 EMB-04=EMB-08
EMB-05=EMB-09 KRN-02=KRN-03 KRN-03=KRN-01 WIN-11=KRN-01 WIN-03=WIN-16 WIN-04=WIN-16 WIN-12=WIN-13 MAC-03=MAC-01 FFI-01=FFI-01 FFI-03=FFI-03 DIS-02=DIS-02 DIS-03=DIS-03 DIS-04=DIS-04 BLD-01=BLD-01 BLD-02=BLD-01 BLD-03=BLD-01
BLD-04=BLD-01 BLD-05=BLD-01 BLD-06=BLD-04 BLD-09=BLD-06 BLD-10=BLD-05 SAF-01=SAF-01 SAF-02=SAF-02 SAF-03=SAF-03 SAF-04=SAF-04 SAF-05=SAF-05 SAF-06=SAF-06 SAF-07=CON-04 SAF-09=SAF-09 SAF-10=SAF-07 SAF-11=SAF-08 SAF-12=EMB-01
ACC-01=ACC-01 ACC-02=ACC-03 QLT-01=QLT-01 QLT-03=QLT-03 QLT-05=QLT-04 QLT-06=QLT-05 TCH-01=BLD-01 TCH-02=TCH-03 TCH-03=TCH-01 OLD-05=OLD-06 OLD-06=OLD-08 OLD-07=OLD-07 OLD-08=OLD-09 OLD-09=OLD-10 OLD-10=BLD-08 ANA-01=ANA-01
ANA-02=ANA-01
""".split())
DROP = {"C-OLD-01", "C-OLD-03", "C-OLD-04"}        # about C only
RULES, PROOF, REPAIR, KIND, INSPECTION = {}, {}, {}, {}, set()
for prefix, table in (("CPP-", CPP), ("C-", FROM_C)):
    for row in table.strip().split("\n"):
        rid, cwe, kind, how, title, proof, repair = [x.replace("\\|", "|").strip() for x in re.split(r"(?<!\\)\|", row)]
        RULES[prefix + rid] = (cwe, title)
        KIND[prefix + rid], PROOF[prefix + rid], REPAIR[prefix + rid] = kind, proof, repair
        if how == "I":
            INSPECTION.add(prefix + rid)


def name(rule):
    """The name a finding of the C detectors gets here, or None when it does not apply to C++."""
    return None if rule in DROP else "CPP-" + SAME[rule[2:]] if rule.startswith("C-") and rule[2:] in SAME else rule


# check -> nearest rules of the SEI CERT standards | C++ Core Guidelines
NEAREST = {k.strip(): v.strip() for k, v in (x.split("=") for x in """
CPP-OWN-01=MEM51-CPP | R.10; CPP-OWN-02=MEM51-CPP | ES.61; CPP-OWN-03=MEM50-CPP | ES.65; CPP-OWN-04=MEM51-CPP | R.11; CPP-OWN-05=MEM56-CPP | R.20; CPP-OWN-06=MEM56-CPP | R.20; CPP-OWN-07=ERR57-CPP | R.1, E.13; CPP-OWN-08=ERR57-CPP
| R.1; CPP-OWN-09=MEM50-CPP | R.37; CPP-OWN-10= | R.24; CPP-OWN-11= | ES.65; CPP-OWN-13=MEM56-CPP | ; CPP-OWN-14=MEM51-CPP | R.1; CPP-OWN-15=EXP60-CPP | I.26; CPP-OWN-17=MEM52-CPP | ; CPP-OWN-18=MEM52-CPP | ; CPP-OWN-19=MEM54-CPP
| ; CPP-OWN-20=MEM53-CPP | ; CPP-OWN-21=DCL54-CPP | R.15; CPP-OWN-22=EXP57-CPP | ; CPP-OWN-23=MEM55-CPP | ; CPP-OWN-26=MEM57-CPP | ; CPP-OWN-27=OOP56-CPP | ; CPP-LIF-01=EXP54-CPP | F.43; CPP-LIF-02=EXP54-CPP | ;
CPP-LIF-03=EXP54-CPP | ; CPP-LIF-04=EXP54-CPP | C.12; CPP-LIF-05=EXP54-CPP | ; CPP-LIF-06=EXP54-CPP | ; CPP-LIF-07=EXP54-CPP | ; CPP-LIF-08=EXP54-CPP | ; CPP-LIF-11=EXP54-CPP, MEM53-CPP | C.90; CPP-LIF-13=EXP54-CPP | F.43;
CPP-LAM-01=EXP61-CPP | F.53; CPP-LAM-02=EXP61-CPP | F.53; CPP-LAM-03= | F.54; CPP-LAM-04= | F.54; CPP-LAM-05=CON52-CPP | CP.2; CPP-COR-01= | CP.53; CPP-COR-02= | CP.51; CPP-COR-04= | CP.52; CPP-ITR-01=CTR51-CPP | ES.65;
CPP-ITR-02=CTR51-CPP | ; CPP-ITR-03=CTR51-CPP | ; CPP-ITR-04=CTR50-CPP, CTR53-CPP | ; CPP-ITR-05=CTR50-CPP | ES.55; CPP-ITR-06=CTR53-CPP | ; CPP-ITR-07=CTR52-CPP | ; CPP-ITR-08=CTR50-CPP | ; CPP-ITR-09=CTR50-CPP | ;
CPP-ITR-10=CTR53-CPP | ; CPP-ITR-13=CTR51-CPP | ; CPP-ITR-14=INT30-C | ES.104; CPP-ITR-15=CTR55-CPP | ; CPP-ALG-01=CTR57-CPP | ; CPP-ALG-06=CTR58-CPP | ; CPP-STR-01=STR50-CPP | ; CPP-STR-02=STR51-CPP | ; CPP-STR-03=STR50-CPP | ;
CPP-STR-05=STR50-CPP | ; CPP-STR-06=STR53-CPP | ; CPP-STR-07=ERR62-CPP | ; CPP-STR-09=FIO30-C | ; CPP-CLS-01= | C.21, C.33; CPP-CLS-02= | C.21; CPP-CLS-03=OOP54-CPP | C.62; CPP-CLS-04=EXP53-CPP | C.41; CPP-CLS-05=OOP53-CPP | C.13,
C.47; CPP-CLS-06= | C.61; CPP-CLS-07=OOP57-CPP | C.90; CPP-CLS-08=OOP57-CPP, EXP62-CPP | ; CPP-CLS-09= | C.46; CPP-CLS-10= | C.164; CPP-CLS-11= | C.9; CPP-CLS-12= | C.167; CPP-CLS-13= | Con.2; CPP-CLS-14=OOP58-CPP | C.61;
CPP-CLS-17=ERR53-CPP | ; CPP-MOV-01=EXP63-CPP | C.64; CPP-MOV-02= | C.64; CPP-MOV-03= | C.66; CPP-MOV-04=EXP63-CPP | F.19; CPP-MOV-05= | F.48, ES.56; CPP-MOV-06=EXP50-CPP, EXP63-CPP | ES.44; CPP-POL-01=OOP52-CPP | C.35, C.127;
CPP-POL-02= | C.146; CPP-POL-03= | C.148; CPP-POL-04= | ES.48; CPP-POL-05=EXP55-CPP | ES.50; CPP-POL-06=OOP50-CPP | C.82; CPP-POL-07=OOP51-CPP | ES.63; CPP-POL-08=CTR56-CPP, EXP51-CPP | C.152; CPP-POL-09= | C.128; CPP-POL-10= |
C.140; CPP-POL-11= | C.138; CPP-POL-12=OOP50-CPP | C.82; CPP-POL-13= | C.137; CPP-POL-16=OOP55-CPP, EXP59-CPP | ; CPP-UNI-01=EXP62-CPP | C.183; CPP-UNI-05=INT50-CPP | ; CPP-TMP-01= | T.47; CPP-TMP-02=DCL60-CPP | T.144;
CPP-TMP-03=DCL58-CPP | ; CPP-TMP-04= | T.69; CPP-TMP-05=DCL50-CPP | F.55; CPP-TMP-06=PRE31-C | ES.31; CPP-TMP-07= | T.20; CPP-UND-01=DCL56-CPP | I.22; CPP-UND-02=DCL56-CPP | I.22; CPP-UND-03=DCL60-CPP | ; CPP-UND-04=EXP50-CPP |
ES.43; CPP-UND-05=MSC52-CPP | ; CPP-UND-06=EXP53-CPP | ES.20; CPP-UND-07= | CP.8; CPP-UND-10=DCL51-CPP | ; CPP-UND-11=DCL53-CPP | ; CPP-UND-12=DCL59-CPP | SF.2; CPP-UND-13=EXP52-CPP | ; CPP-UND-14=EXP56-CPP, EXP58-CPP | ;
CPP-NUM-01=INT31-C | ES.46; CPP-NUM-02=INT31-C | ES.100; CPP-NUM-03=INT30-C, INT32-C | ES.103; CPP-NUM-04=INT34-C | ; CPP-NUM-05=INT33-C | ES.105; CPP-NUM-06=FLP04-C | ; CPP-NUM-07=FLP02-C, FLP30-C | ; CPP-NUM-08=INT18-C | ES.103;
CPP-NUM-10=EXP62-CPP | ; CPP-EXC-01=DCL57-CPP, ERR50-CPP | C.36, E.16; CPP-EXC-02=ERR51-CPP | ; CPP-EXC-03=ERR59-CPP | ; CPP-EXC-04= | E.17; CPP-EXC-05=ERR61-CPP | E.15; CPP-EXC-06=ERR54-CPP | E.31; CPP-EXC-08=ERR56-CPP | ;
CPP-EXC-09=CON51-CPP | CP.20; CPP-EXC-10=ERR33-C | E.27; CPP-EXC-11= | E.26; CPP-EXC-12=ERR55-CPP | E.30; CPP-EXC-15=ERR57-CPP | C.42, E.13; CPP-EXC-16=ERR50-CPP | ; CPP-EXC-17=ERR52-CPP | ; CPP-EXC-18=ERR58-CPP | I.22;
CPP-EXC-19=ERR60-CPP | E.16; CPP-EXC-20=MSC53-CPP | ; CPP-CON-01=CON43-C | CP.2, CP.50; CPP-CON-02= | CP.23, CP.25; CPP-CON-03= | CP.26; CPP-CON-04=CON53-CPP | CP.21; CPP-CON-05= | CP.44; CPP-CON-06=CON54-CPP | CP.42; CPP-CON-07=
| CP.110; CPP-CON-09= | CP.100; CPP-CON-10=CON02-C | CP.8, CP.200; CPP-CON-12= | CP.22; CPP-CON-14= | CP.41; CPP-CON-15=MSC54-CPP | ; CPP-CON-16=CON56-CPP | ; CPP-CON-19=CON50-CPP | ; CPP-CON-20=CON52-CPP | ; CPP-CON-21=CON55-CPP
| ; CPP-IOS-05=FIO06-C | ; CPP-IOS-04=FIO02-C | ; CPP-IOS-07=FIO21-C | ; CPP-IOS-11=FIO50-CPP | ; CPP-IOS-03=FIO45-C | ; CPP-IOS-12=FIO51-CPP | ; CPP-SER-08=DCL55-CPP | ; CPP-CMD-01=ENV33-C, STR02-C | ; CPP-CRY-01=MSC50-CPP,
MSC51-CPP | ; CPP-SEC-01=MSC41-C | ; CPP-SEC-02=MSC41-C | ; CPP-OWN-25=MEM03-C | ; CPP-WIN-09=ERR59-CPP | ; CPP-WIN-18=ERR57-CPP | R.1; CPP-FFI-02=ERR59-CPP | ; CPP-FFI-05=EXP60-CPP | I.26; CPP-EMB-05= | CP.200; CPP-EMB-11= |
Per.6; CPP-ABI-03= | I.27; CPP-ABI-01=EXP60-CPP | I.26; CPP-BLD-04=MSC00-C | P.12; CPP-QLT-01= | F.3; CPP-QLT-02= | F.2; CPP-QLT-07= | SF.9; CPP-QLT-08=MSC01-C | ES.79; CPP-QLT-09=EXP45-C, MSC17-C | ES.78, ES.85; CPP-QLT-10= |
I.24; CPP-NUM-12= | I.4; CPP-OLD-01= | R.21; CPP-OLD-11= | ES.47, ES.48, R.11; CPP-OLD-12= | P.2; CPP-ANA-01=MSC00-C | P.12; C-MEM-01=STR31-C, MSC24-C | ; C-MEM-02=STR31-C | ; C-MEM-03=STR31-C | ; C-MEM-04=STR31-C | ;
C-MEM-05=STR31-C | ; C-MEM-06=ARR38-C | ; C-MEM-07=STR31-C | ; C-MEM-08=STR32-C | ; C-MEM-09=ARR38-C, EXP01-C | ; C-MEM-10=ARR32-C | ; C-MEM-12=MEM30-C | ; C-MEM-13=MEM30-C | ; C-MEM-14=MEM34-C | ; C-MEM-15=MEM31-C | ;
C-MEM-16=ERR33-C, EXP34-C | ; C-MEM-17=STR31-C, MEM35-C | ; C-MEM-18=INT30-C, MEM35-C | ; C-MEM-19=MEM35-C | ; C-MEM-21=ARR30-C | ; C-MEM-24=ERR33-C | ; C-MEM-25=ARR30-C | ; C-MEM-26=STR32-C | ; C-MEM-27=ARR39-C | ;
C-MEM-28=ARR38-C | ; C-MEM-29=MEM31-C | ; C-MEM-30=ARR30-C | ; C-MEM-31=ARR30-C, ARR38-C | ; C-MEM-33=EXP34-C | ; C-MEM-34=MEM31-C | ; C-MEM-35=ARR30-C, ARR38-C | ; C-INT-01=ERR34-C | ; C-INT-05=MSC12-C | ; C-INT-06=INT30-C | ;
C-INT-08=STR37-C | ; C-INT-09=FIO34-C | ; C-FMT-01=FIO30-C | ; C-FMT-02=FIO30-C | ; C-FMT-03=FIO47-C | ; C-PRV-01=POS37-C | ; C-PRV-02=POS36-C | ; C-PRV-03=ENV02-C | ; C-CRY-04=MSC06-C | ; C-CON-02=SIG31-C | ; C-CON-04=CON33-C | ;
C-CON-05=CON43-C | ; C-CON-09=ERR33-C | ; C-ERR-02=EXP34-C, ERR33-C | ; C-ERR-04=EXP44-C, PRE31-C | ; C-ERR-06=ERR30-C, ERR34-C | ; C-ERR-07=ERR33-C | ; C-LOG-07=EXP00-C | ; C-LOG-09=PRE01-C, PRE02-C | ; C-LOG-10=MSC07-C | ;
C-LOG-11=EXP00-C | ; C-LOG-12=PRE10-C | ; C-RES-01=FIO42-C | ; C-RES-02=MEM05-C | ; C-UND-02=STR30-C | ; C-UND-03=INT32-C | ; C-QLT-04=MSC13-C | ; C-OLD-02=MSC24-C |
""".replace("\n", " ").split(";") if x.strip())}


def standards():
    out = ["# Checks and coding standards", "", "Which rule of two public coding standards covers the same topic as each check. Use it to plan a review or to explain a finding to a team that works with one of them.", "",
           "It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule. Entries that end in `-CPP` are rules of the SEI CERT C++ Coding Standard, and those that end in `-C` are from the C standard, for topics where C++ adds nothing of its own. Numbers of the C++ Core Guidelines were compared with the list of December 2026.", "",
           "**MISRA C++:2023** (Guidelines for the use of C++17 in critical systems, with Technical Corrigendum 1 of 2026) also takes in AUTOSAR C++14. Its rules are licensed text, so they are not listed or matched here. A team that must comply needs its own copy and a tool that is qualified for it.", "",
           "| Check | Defect | SEI CERT | C++ Core Guidelines |", "|---|---|---|---|"]
    for k, v in NEAREST.items():
        cert, core = [x.strip() or "none" for x in v.split("|")]
        out.append(f"| {k} | {RULES[k][1].replace('|', '&#124;')} | {cert} | {core} |")
    rest = [r for r in RULES if r not in NEAREST]
    out += ["", f"{len(NEAREST)} of {len(RULES)} checks have a close match. The others are about builds, platforms, devices, cryptography, access or age, where these standards say little or nothing: {', '.join(rest)}.", "",
            "This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`."]
    return "\n".join(out) + "\n"


def page():
    esc = lambda x: x.replace("|", "\\|")
    out = ["# Checks", "", f"The {len(RULES)} checks the tools make by themselves: {sum(r.startswith('CPP-') for r in RULES)} for C++ (`CPP-`), and {sum(r.startswith('C-') for r in RULES)} carried in from the C skill (`C-`), because C++ programs use the C library, C arrays and C interfaces too. They are the fast part of the skill, not its scope: the full scope is `language-surface.md`.", "",
           "\"Inspection\" means the line, build or compiled file settles the question and no test is needed.", "",
           "This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.", ""]
    for prefix, groups, after in (("CPP-", GROUPS, ""), ("C-", C_GROUPS, " (from the C skill)")):
        for g, name_ in groups.items():
            rows = [r for r in RULES if r.startswith(prefix) and r.split("-")[1] == g]
            if not rows:
                continue
            out += [f"## {name_}{after}", "", "| Check | Defect | How to prove it | Repair direction |", "|---|---|---|---|"]
            out += [f"| {r} | {esc(RULES[r][1])} ({RULES[r][0]}) | {'Inspection. ' if r in INSPECTION and not PROOF[r].startswith('Inspection') else ''}{esc(PROOF[r])} | {esc(REPAIR[r])} |" for r in rows]
            out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    if "--write" in sys.argv:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "references", "checks.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(page())
        with open(os.path.join(os.path.dirname(path), "coding-standards.md"), "w", encoding="utf-8") as fh:
            fh.write(standards())
    else:
        for r, v in RULES.items():
            print(f"{r}  {v[0]:<9} {KIND[r]:<7} {v[1]}")
    print(f"{len(RULES)} checks, {len(INSPECTION)} settled by reading, {len(RULES) - len(INSPECTION)} need a test")
