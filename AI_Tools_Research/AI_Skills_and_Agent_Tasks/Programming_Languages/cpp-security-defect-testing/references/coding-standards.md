# Checks and coding standards

Which rule of two public coding standards covers the same topic as each check. Use it to plan a review or to explain a finding to a team that works with one of them.

It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule. Entries that end in `-CPP` are rules of the SEI CERT C++ Coding Standard, and those that end in `-C` are from the C standard, for topics where C++ adds nothing of its own. Numbers of the C++ Core Guidelines were compared with the list of December 2026.

**MISRA C++:2023** (Guidelines for the use of C++17 in critical systems, with Technical Corrigendum 1 of 2026) also takes in AUTOSAR C++14. Its rules are licensed text, so they are not listed or matched here. A team that must comply needs its own copy and a tool that is qualified for it.

| Check | Defect | SEI CERT | C++ Core Guidelines |
|---|---|---|---|
| CPP-OWN-01 | new released with free(), or malloc released with delete | MEM51-CPP | R.10 |
| CPP-OWN-02 | new[] released with delete, or new released with delete[] | MEM51-CPP | ES.61 |
| CPP-OWN-03 | Object used after delete | MEM50-CPP | ES.65 |
| CPP-OWN-04 | Object deleted twice | MEM51-CPP | R.11 |
| CPP-OWN-05 | Two smart pointers made from the same raw pointer | MEM56-CPP | R.20 |
| CPP-OWN-06 | Smart pointer made from this, a reference or a local object | MEM56-CPP | R.20 |
| CPP-OWN-07 | Raw new with an early return or throw before the delete | ERR57-CPP | R.1, E.13 |
| CPP-OWN-08 | Result of release() is thrown away, so nobody frees the object | ERR57-CPP | R.1 |
| CPP-OWN-09 | Pointer from get() kept after its smart pointer is gone or was reset | MEM50-CPP | R.37 |
| CPP-OWN-10 | shared_ptr objects point at each other in a circle and are never freed | none | R.24 |
| CPP-OWN-11 | weak_ptr::lock() result used without a check | none | ES.65 |
| CPP-OWN-13 | shared_from_this() called in a constructor, or on an object no shared_ptr owns | MEM56-CPP | none |
| CPP-OWN-14 | Smart pointer with the wrong deleter: array, file, handle or C library object | MEM51-CPP | R.1 |
| CPP-OWN-15 | Memory allocated in one module and released in another with its own heap | EXP60-CPP | I.26 |
| CPP-OWN-17 | Result of new compared with NULL; plain new throws, so the check never runs | MEM52-CPP | none |
| CPP-OWN-18 | new (std::nothrow) result used without a check | MEM52-CPP | none |
| CPP-OWN-19 | Placement new into storage that is too small or not aligned | MEM54-CPP | none |
| CPP-OWN-20 | Object made with placement new is never destroyed, or destroyed twice | MEM53-CPP | none |
| CPP-OWN-21 | Class has its own operator new without the matching operator delete | DCL54-CPP | R.15 |
| CPP-OWN-22 | delete through a void or incomplete type; the destructor does not run | EXP57-CPP | none |
| CPP-OWN-23 | Own allocator breaks the rules: unequal allocators, wrong alignment or wrong size on release | MEM55-CPP | none |
| CPP-OWN-26 | Type that needs more alignment than plain new gives, before C++17 | MEM57-CPP | none |
| CPP-OWN-27 | Own new_handler, terminate handler or replaced operator new breaks its duty: returns when it must not, or throws the wrong type | OOP56-CPP | none |
| CPP-LIF-01 | Reference, pointer or view to a local object returned | EXP54-CPP | F.43 |
| CPP-LIF-02 | string_view or span made from a temporary | EXP54-CPP | none |
| CPP-LIF-03 | c_str() or data() of a temporary string kept in a pointer | EXP54-CPP | none |
| CPP-LIF-04 | string_view, span or reference kept in a class; the source can die first | EXP54-CPP | C.12 |
| CPP-LIF-05 | Reference bound to an element of a temporary, or to what its member function returns; its life is not extended | EXP54-CPP | none |
| CPP-LIF-06 | Range-based for over a function result that points into a temporary; safe only from C++23 on | EXP54-CPP | none |
| CPP-LIF-07 | Conditional operator or std::min, std::max returns a reference to a temporary | EXP54-CPP | none |
| CPP-LIF-08 | initializer_list kept longer than the statement that made it | EXP54-CPP | none |
| CPP-LIF-11 | Object used before its constructor ran or after its destructor | EXP54-CPP, MEM53-CPP | C.90 |
| CPP-LIF-13 | Function returns a reference to an argument that may be a temporary | EXP54-CPP | F.43 |
| CPP-LAM-01 | Lambda captures a local by reference and runs after the function has returned | EXP61-CPP | F.53 |
| CPP-LAM-02 | Lambda captures this and is stored, queued or given to a thread | EXP61-CPP | F.53 |
| CPP-LAM-03 | Lambda with [=] uses members: it captures the pointer this, not a copy | none | F.54 |
| CPP-LAM-04 | Default capture hides what a stored lambda keeps alive or shares | none | F.54 |
| CPP-LAM-05 | Lambda given to several threads changes what it captured by reference | CON52-CPP | CP.2 |
| CPP-COR-01 | Coroutine takes a reference, view or this that can die while it is suspended | none | CP.53 |
| CPP-COR-02 | Coroutine written as a lambda with captures; the lambda dies before it resumes | none | CP.51 |
| CPP-COR-04 | Lock held over co_await; another thread can release it | none | CP.52 |
| CPP-ITR-01 | Iterator, pointer or reference used after the container grew, shrank or was cleared | CTR51-CPP | ES.65 |
| CPP-ITR-02 | Element erased in a loop and the old iterator used again | CTR51-CPP | none |
| CPP-ITR-03 | Container changed inside a range-based for over it | CTR51-CPP | none |
| CPP-ITR-04 | end() read, or a search result used without comparing it with end() | CTR50-CPP, CTR53-CPP | none |
| CPP-ITR-05 | operator[] with an index from outside; it checks nothing | CTR50-CPP | ES.55 |
| CPP-ITR-06 | Iterators of two different containers in one range | CTR53-CPP | none |
| CPP-ITR-07 | std::copy, transform or merge writes into a target with too little room | CTR52-CPP | none |
| CPP-ITR-08 | reserve() used as if it were resize(); elements do not exist yet | CTR50-CPP | none |
| CPP-ITR-09 | front(), back(), pop or top on an empty container | CTR50-CPP | none |
| CPP-ITR-10 | Three-iterator std::equal, mismatch or is_permutation with a shorter second range | CTR53-CPP | none |
| CPP-ITR-13 | Range of a container inserted into or assigned to the same container | CTR51-CPP | none |
| CPP-ITR-14 | size() - 1 on an empty container wraps to a huge number | INT30-C | ES.104 |
| CPP-ITR-15 | Iterator moved past the end with + or std::advance | CTR55-CPP | none |
| CPP-ALG-01 | Comparison for sort, set or map is not a strict order (uses <=, or NaN) | CTR57-CPP | none |
| CPP-ALG-06 | Function object with state gives different results because algorithms copy it | CTR58-CPP | none |
| CPP-STR-01 | data() of a string_view passed to a function that needs a terminator | STR50-CPP | none |
| CPP-STR-02 | std::string or string_view made from a pointer that can be NULL | STR51-CPP | none |
| CPP-STR-03 | std::string changed through c_str(), or data() written past size() | STR50-CPP | none |
| CPP-STR-05 | cin >> char array without a width | STR50-CPP | none |
| CPP-STR-06 | find() result npos used as a position or length | STR53-CPP | none |
| CPP-STR-07 | stoi, stod or strtod accepts text after the number, or a stream extraction is not checked | ERR62-CPP | none |
| CPP-STR-09 | std::vformat, fmt::runtime or printf style format from a variable | FIO30-C | none |
| CPP-CLS-01 | Class owns memory or a handle and has no copy operations of its own | none | C.21, C.33 |
| CPP-CLS-02 | Destructor, copy or move written without the others (rule of three or five) | none | C.21 |
| CPP-CLS-03 | Copy assignment releases its own data before it copies from itself | OOP54-CPP | C.62 |
| CPP-CLS-04 | Member is not set in every constructor | EXP53-CPP | C.41 |
| CPP-CLS-05 | Members listed in another order than declared; one uses another before it is set | OOP53-CPP | C.13, C.47 |
| CPP-CLS-06 | Copy, move, swap or comparison forgets a member or the base class | none | C.61 |
| CPP-CLS-07 | memset, memcpy or ZeroMemory on an object that is not trivial; it destroys its hidden parts | OOP57-CPP | C.90 |
| CPP-CLS-08 | memcmp or a hash over a struct also reads padding bytes | OOP57-CPP, EXP62-CPP | none |
| CPP-CLS-09 | Constructor with one argument converts silently because it is not explicit | none | C.46 |
| CPP-CLS-10 | Conversion operator turns an object into bool or a number where nobody expects it | none | C.164 |
| CPP-CLS-11 | Public function returns a writable reference or handle to private data | none | C.9 |
| CPP-CLS-12 | Overloaded &&, &#124;&#124; or comma loses its order of evaluation | none | C.167 |
| CPP-CLS-13 | const member function changes shared data through mutable, a cast or a pointer | none | Con.2 |
| CPP-CLS-14 | Copy constructor or assignment changes the object it copies from | OOP58-CPP | C.61 |
| CPP-CLS-17 | Handler of a constructor or destructor function-try-block uses members that are already gone | ERR53-CPP | none |
| CPP-MOV-01 | Object used after std::move | EXP63-CPP | C.64 |
| CPP-MOV-02 | Move operation leaves the old object pointing at what it gave away | none | C.64 |
| CPP-MOV-03 | Move operation is not noexcept, so containers copy, or lose elements when it throws | none | C.66 |
| CPP-MOV-04 | std::forward or std::move used twice on the same argument, or in a loop | EXP63-CPP | F.19 |
| CPP-MOV-05 | std::move on a const object or on a return value: it copies, or stops the compiler from saving the copy | none | F.48, ES.56 |
| CPP-MOV-06 | Object moved from in one argument and read in another argument of the same call | EXP50-CPP, EXP63-CPP | ES.44 |
| CPP-POL-01 | Object deleted through a base class without a virtual destructor | OOP52-CPP | C.35, C.127 |
| CPP-POL-02 | static_cast to a derived class from an object of another class | none | C.146 |
| CPP-POL-03 | dynamic_cast result used without a check for NULL | none | C.148 |
| CPP-POL-04 | reinterpret_cast or C cast between types that are not related | none | ES.48 |
| CPP-POL-05 | const_cast or C cast removes const and the object is changed | EXP55-CPP | ES.50 |
| CPP-POL-06 | Virtual function called in a constructor or destructor; the derived one does not run | OOP50-CPP | C.82 |
| CPP-POL-07 | Object sliced: derived object copied into a base by value | OOP51-CPP | ES.63 |
| CPP-POL-08 | Array of derived objects used through a base pointer | CTR56-CPP, EXP51-CPP | C.152 |
| CPP-POL-09 | Function meant to override does not: signature, const or default argument differs | none | C.128 |
| CPP-POL-10 | Default argument of a virtual function differs in the derived class | none | C.140 |
| CPP-POL-11 | Derived function hides the overloads of the base | none | C.138 |
| CPP-POL-12 | Pure virtual function called during construction or destruction | OOP50-CPP | C.82 |
| CPP-POL-13 | Diamond inheritance without virtual base: two copies of the same state | none | C.137 |
| CPP-POL-16 | Pointer to member used on a class that does not have it, or offsetof on a type where it is not valid | OOP55-CPP, EXP59-CPP | none |
| CPP-UNI-01 | Union member read that was not the last one written | EXP62-CPP | C.183 |
| CPP-UNI-05 | Number from outside cast to an enum without a range check | INT50-CPP | none |
| CPP-TMP-01 | Forwarding constructor or template takes the place of the copy constructor | none | T.47 |
| CPP-TMP-02 | Specialization is declared in one file only, so two files use different code (one definition rule) | DCL60-CPP | T.144 |
| CPP-TMP-03 | Specialization or overload added to namespace std that is not allowed | DCL58-CPP | none |
| CPP-TMP-04 | Unqualified call finds a function of another namespace through its arguments | none | T.69 |
| CPP-TMP-05 | C style variadic function gets an object that is not trivial | DCL50-CPP | F.55 |
| CPP-TMP-06 | Function-like macro where a constexpr function, template or constant fits | PRE31-C | ES.31 |
| CPP-TMP-07 | Concept or requires clause that checks nothing | none | T.20 |
| CPP-UND-01 | Global object uses a global of another file before it is set up (static order) | DCL56-CPP | I.22 |
| CPP-UND-02 | Global object used after its destructor at the end of the program | DCL56-CPP | I.22 |
| CPP-UND-03 | Class, inline function or template defined differently in two files | DCL60-CPP | none |
| CPP-UND-04 | Two changes, or a change and a read, in one expression without an order | EXP50-CPP | ES.43 |
| CPP-UND-05 | Function that returns a value reaches its end without return | MSC52-CPP | none |
| CPP-UND-06 | Variable read before it has a value. Undefined up to C++23; the C++26 draft gives it a wrong but defined value | EXP53-CPP | ES.20 |
| CPP-UND-07 | Endless loop without an effect; the compiler may remove it | none | CP.8 |
| CPP-UND-10 | Reserved name, or a lifetime rule broken by std::launder or start_lifetime_as used wrongly | DCL51-CPP | none |
| CPP-UND-11 | Declaration that is read as a function: Type name(); or Type a(Other()); | DCL53-CPP | none |
| CPP-UND-12 | Unnamed namespace, static data or non-inline variable in a header: each file gets its own copy | DCL59-CPP | SF.2 |
| CPP-UND-13 | Side effect inside sizeof, decltype, noexcept or typeid that never happens, or happens when not expected | EXP52-CPP | none |
| CPP-UND-14 | C function pointer or callback with C++ linkage, or va_start on a reference or promoted type | EXP56-CPP, EXP58-CPP | none |
| CPP-NUM-01 | Value cut or its sign changed in a conversion between types | INT31-C | ES.46 |
| CPP-NUM-02 | Signed and unsigned compared or mixed; -1 becomes huge | INT31-C | ES.100 |
| CPP-NUM-03 | Size or index from outside calculated with an overflow | INT30-C, INT32-C | ES.103 |
| CPP-NUM-04 | Shift by a negative or too large amount | INT34-C | none |
| CPP-NUM-05 | Division or remainder by zero, or smallest value by -1 | INT33-C | ES.105 |
| CPP-NUM-06 | NaN or infinity passes a range check, clamp, min or max | FLP04-C | none |
| CPP-NUM-07 | Floating point used as counter, key, money or for exact equality | FLP02-C, FLP30-C | none |
| CPP-NUM-08 | Integer division or overflow happens before the result becomes a wider or real number | INT18-C | ES.103 |
| CPP-NUM-10 | Bit field, enum or struct layout taken as given in messages or registers | EXP62-CPP | none |
| CPP-EXC-01 | Exception leaves a destructor, or a function marked noexcept, and ends the process | DCL57-CPP, ERR50-CPP | C.36, E.16 |
| CPP-EXC-02 | Exception leaves main, a thread, a task or an interrupt with nobody to catch it | ERR51-CPP | none |
| CPP-EXC-03 | Exception crosses into C code, a callback, a plug-in or another module | ERR59-CPP | none |
| CPP-EXC-04 | catch (...) or an empty handler hides the error and goes on | none | E.17 |
| CPP-EXC-05 | Exception caught by value and cut to its base class | ERR61-CPP | E.15 |
| CPP-EXC-06 | Base class caught before the derived class, so the second handler never runs | ERR54-CPP | E.31 |
| CPP-EXC-08 | Exception between two steps leaves the object half changed or a resource open | ERR56-CPP | none |
| CPP-EXC-09 | Exception between lock() and unlock() keeps the lock | CON51-CPP | CP.20 |
| CPP-EXC-10 | Error code, expected or [[nodiscard]] result is ignored | ERR33-C | E.27 |
| CPP-EXC-11 | Built without exceptions (-fno-exceptions), and library calls that would throw now end the process | none | E.26 |
| CPP-EXC-12 | Old dynamic exception specification, throw(X): anything else ends the process. Removed in C++17 | ERR55-CPP | E.30 |
| CPP-EXC-15 | Constructor throws after it took a raw resource; the destructor does not run | ERR57-CPP | C.42, E.13 |
| CPP-EXC-16 | exit, abort, quick_exit or terminate called in the middle: destructors and safe states are skipped | ERR50-CPP | none |
| CPP-EXC-17 | setjmp and longjmp jump over objects with destructors, or a C library does | ERR52-CPP | none |
| CPP-EXC-18 | Exception thrown before main starts, from a global object | ERR58-CPP | I.22 |
| CPP-EXC-19 | Exception type whose copy can throw | ERR60-CPP | E.16 |
| CPP-EXC-20 | Function marked [[noreturn]] returns on some path | MSC53-CPP | none |
| CPP-CON-01 | Data shared by threads without a lock or atomic | CON43-C | CP.2, CP.50 |
| CPP-CON-02 | std::thread destroyed while still joinable ends the process | none | CP.23, CP.25 |
| CPP-CON-03 | Detached thread uses objects that are already gone | none | CP.26 |
| CPP-CON-04 | Two locks taken in different order | CON53-CPP | CP.21 |
| CPP-CON-05 | lock_guard without a name, or unique_lock declared as a function: nothing is locked | none | CP.44 |
| CPP-CON-06 | condition_variable wait without a condition; wakes up without a reason or misses the signal | CON54-CPP | CP.42 |
| CPP-CON-07 | Double checked locking or lazy setup without atomic or call_once | none | CP.110 |
| CPP-CON-09 | Weak memory order without a proof; works on x86 and fails on Arm | none | CP.100 |
| CPP-CON-10 | volatile used to share data between threads | CON02-C | CP.8, CP.200 |
| CPP-CON-12 | Callback, virtual or outside function called while a lock is held | none | CP.22 |
| CPP-CON-14 | Thread for each request, or a queue without a limit | none | CP.41 |
| CPP-CON-15 | Signal handler uses C++ objects, allocation, locks or streams | MSC54-CPP | none |
| CPP-CON-16 | Recursive or shared lock upgraded or taken again by the same thread | CON56-CPP | none |
| CPP-CON-19 | Mutex, condition variable or barrier destroyed while a thread still holds or waits on it | CON50-CPP | none |
| CPP-CON-20 | Neighbor bit fields, or vector<bool> elements, changed by two threads | CON52-CPP | none |
| CPP-CON-21 | notify_one wakes a thread that cannot use the signal, and the right one keeps waiting | CON55-CPP | none |
| CPP-IOS-05 | File made by a stream gets the default rights, or shared memory is open to all | FIO06-C | none |
| CPP-IOS-04 | Path from outside opened without keeping it in its folder; joined with / an absolute path replaces the folder | FIO02-C | none |
| CPP-IOS-07 | Temporary file name made by hand or with tmpnam | FIO21-C | none |
| CPP-IOS-11 | File stream read and written in turn without a seek or flush between | FIO50-CPP | none |
| CPP-IOS-03 | std::filesystem::exists, then open: it can change in between | FIO45-C | none |
| CPP-IOS-12 | Result of close or flush never looked at; a full disk is not noticed | FIO51-CPP | none |
| CPP-SER-08 | Bytes sent out contain padding or memory that was never set | DCL55-CPP | none |
| CPP-CMD-01 | Shell command built from text (std::system, popen, boost::process with shell) | ENV33-C, STR02-C | none |
| CPP-CRY-01 | Secret from std::mt19937, rand or a fixed seed | MSC50-CPP, MSC51-CPP | none |
| CPP-SEC-01 | Password, key or token written in the source, resource file or project | MSC41-C | none |
| CPP-SEC-02 | Built-in account or back door | MSC41-C | none |
| CPP-OWN-25 | Secret stays in memory after std::string, vector or smart pointer releases it | MEM03-C | none |
| CPP-WIN-09 | Exception leaves a COM method, window procedure or callback | ERR59-CPP | none |
| CPP-WIN-18 | HANDLE, GDI object or window leaks | ERR57-CPP | R.1 |
| CPP-FFI-02 | Exception leaves a function called by another language | ERR59-CPP | none |
| CPP-FFI-05 | std::string, vector or exception passed between modules built differently | EXP60-CPP | I.26 |
| CPP-EMB-05 | Register reached through a reference or bit field that is not volatile, or with several accesses where one is meant | none | CP.200 |
| CPP-EMB-11 | Virtual calls, exceptions or type information in a loop with a time limit, never measured | none | Per.6 |
| CPP-ABI-03 | Public class of a library changed: new member, virtual function or order, and old programs still load it | none | I.27 |
| CPP-ABI-01 | Objects, libraries or plug-ins built with different compilers, standards, _GLIBCXX_USE_CXX11_ABI, runtime or iterator debug level | EXP60-CPP | I.26 |
| CPP-BLD-04 | Warnings off: -Wall -Wextra -Wconversion -Wnon-virtual-dtor -Wold-style-cast, or /W4 | MSC00-C | P.12 |
| CPP-QLT-01 | Function has too many paths to test well | none | F.3 |
| CPP-QLT-02 | Class tree too deep, or one class does too much | none | F.2 |
| CPP-QLT-07 | Headers or modules depend on each other in a circle | none | SF.9 |
| CPP-QLT-08 | switch over an enum or variant misses a value | MSC01-C | ES.79 |
| CPP-QLT-09 | Assignment in a condition, stray semicolon, missing braces or missing break | EXP45-C, MSC17-C | ES.78, ES.85 |
| CPP-QLT-10 | Two parameters of the same type can be swapped, and somewhere are | none | I.24 |
| CPP-NUM-12 | Plain numbers carry units, and two of them are mixed | none | I.4 |
| CPP-OLD-01 | std::auto_ptr: copying takes the object away. Removed in C++17 | none | R.21 |
| CPP-OLD-11 | Old casts, NULL, raw owning pointers and macros in code that is still changed | none | ES.47, ES.48, R.11 |
| CPP-OLD-12 | Feature of a draft or technical specification used in a product (std::experimental, C++26 contracts and reflection) | none | P.2 |
| CPP-ANA-01 | Defect reported by a compiler or analyzer (GCC, Clang, clang-tidy, MSVC, others by SARIF) | MSC00-C | P.12 |
| C-MEM-01 | gets() reads without any limit | STR31-C, MSC24-C | none |
| C-MEM-02 | String copied into a fixed buffer without a limit (strcpy, stpcpy, wcscpy) | STR31-C | none |
| C-MEM-03 | String appended without a limit (strcat, wcscat) | STR31-C | none |
| C-MEM-04 | sprintf writes variable text without a limit | STR31-C | none |
| C-MEM-05 | scanf reads a string without a width | STR31-C | none |
| C-MEM-06 | Copy length is not compared with the size of the destination | ARR38-C | none |
| C-MEM-07 | strncat given the whole buffer size instead of the space left | STR31-C | none |
| C-MEM-08 | strncpy result may have no terminator | STR32-C | none |
| C-MEM-09 | sizeof of a pointer used as the size of what it points to | ARR38-C, EXP01-C | none |
| C-MEM-10 | Stack space sized by a variable (alloca or variable length array) | ARR32-C | none |
| C-MEM-12 | Memory used after it was freed | MEM30-C | none |
| C-MEM-13 | Memory freed twice | MEM30-C | none |
| C-MEM-14 | free() called on memory that was not allocated | MEM34-C | none |
| C-MEM-15 | realloc result written over the only pointer; the memory is lost if it fails | MEM31-C | none |
| C-MEM-16 | Allocation result used without a check for NULL | ERR33-C, EXP34-C | none |
| C-MEM-17 | Space for a string without room for the terminator | STR31-C, MEM35-C | none |
| C-MEM-18 | Allocation size multiplied without an overflow check | INT30-C, MEM35-C | none |
| C-MEM-19 | Allocated the size of a pointer, not of the object | MEM35-C | none |
| C-MEM-21 | Loop runs one element past the end of the array | ARR30-C | none |
| C-MEM-24 | snprintf result used as a position or length; it can be larger than the buffer | ERR33-C | none |
| C-MEM-25 | Terminator written one byte past the end after a full read | ARR30-C | none |
| C-MEM-26 | Received bytes used as a string without a terminator | STR32-C | none |
| C-MEM-27 | Pointer moved by a sizeof amount, so it is scaled twice | ARR39-C | none |
| C-MEM-28 | Copy limit is the size of the source, not of the destination | ARR38-C | none |
| C-MEM-29 | Early return leaves allocated memory behind | MEM31-C | none |
| C-MEM-30 | Fields read from a message before its length is checked | ARR30-C | none |
| C-MEM-31 | Sizes fixed in the source show that the write does not fit | ARR30-C, ARR38-C | none |
| C-MEM-33 | Pointer used where it is known to be NULL, or before it is checked for NULL | EXP34-C | none |
| C-MEM-34 | Allocated memory is never released in this function or handed on | MEM31-C | none |
| C-MEM-35 | Sizes fixed in the source show that the read goes past the end | ARR30-C, ARR38-C | none |
| C-INT-01 | atoi or a similar function hides bad and out of range numbers | ERR34-C | none |
| C-INT-05 | Unsigned value compared with less than zero; the check can never be true | MSC12-C | none |
| C-INT-06 | Countdown loop on an unsigned variable never ends | INT30-C | none |
| C-INT-08 | Character function called with plain char; negative values read outside its table | STR37-C | none |
| C-INT-09 | getchar or fgetc result kept in a char, so end of file and byte 255 look the same | FIO34-C | none |
| C-FMT-01 | Format string comes from a variable | FIO30-C | none |
| C-FMT-02 | Log message comes from a variable and is used as a format | FIO30-C | none |
| C-FMT-03 | Number of values does not match the format string | FIO47-C | none |
| C-PRV-01 | Result of dropping privileges is ignored | POS37-C | none |
| C-PRV-02 | User changed before the groups, so group rights stay | POS36-C | none |
| C-PRV-03 | Environment variable trusted for a path, command or size | ENV02-C | none |
| C-CRY-04 | Secret cleared with memset just before it goes out of use; the compiler may remove it | MSC06-C | none |
| C-CON-02 | Signal handler changes a variable that is not volatile sig_atomic_t | SIG31-C | none |
| C-CON-04 | Function with hidden shared state used in threaded code (strtok, localtime and others) | CON33-C | none |
| C-CON-05 | Variable shared with an interrupt is not volatile or atomic | CON43-C | none |
| C-CON-09 | Thread or lock call result ignored | ERR33-C | none |
| C-ERR-02 | Result used as a pointer without a check for NULL | EXP34-C, ERR33-C | none |
| C-ERR-04 | assert with a side effect; the work disappears in release builds | EXP44-C, PRE31-C | none |
| C-ERR-06 | strtol result used without checking errno or the end pointer | ERR30-C, ERR34-C | none |
| C-ERR-07 | Result compared with a value the call never returns, so a failure is not seen | ERR33-C | none |
| C-LOG-07 | & or \&#124; mixed with a comparison without brackets | EXP00-C | none |
| C-LOG-09 | Macro arguments or result without brackets | PRE01-C, PRE02-C | none |
| C-LOG-10 | Code after return, break or goto can never run | MSC07-C | none |
| C-LOG-11 | ! applies to one side only, not to the whole comparison | EXP00-C | none |
| C-LOG-12 | Macro with several statements breaks under if | PRE10-C | none |
| C-RES-01 | File, socket or handle opened and never closed in this function | FIO42-C | none |
| C-RES-02 | Function calls itself with no limit on depth | MEM05-C | none |
| C-UND-02 | String literal changed through a pointer | STR30-C | none |
| C-UND-03 | Overflow check that relies on overflow; the compiler may remove it | INT32-C | none |
| C-QLT-04 | Result is stored but never used | MSC13-C | none |
| C-OLD-02 | Obsolete function (bcopy, bzero, index, ftime, usleep and others) | MSC24-C | none |

254 of 481 checks have a close match. The others are about builds, platforms, devices, cryptography, access or age, where these standards say little or nothing: CPP-OWN-12, CPP-OWN-16, CPP-OWN-24, CPP-LIF-09, CPP-LIF-10, CPP-LIF-12, CPP-LIF-14, CPP-LIF-15, CPP-LIF-16, CPP-LAM-06, CPP-COR-03, CPP-COR-05, CPP-ITR-11, CPP-ITR-12, CPP-ITR-16, CPP-ALG-02, CPP-ALG-03, CPP-ALG-04, CPP-ALG-05, CPP-STR-04, CPP-STR-08, CPP-STR-10, CPP-STR-11, CPP-STR-12, CPP-CLS-15, CPP-CLS-16, CPP-POL-14, CPP-POL-15, CPP-UNI-02, CPP-UNI-03, CPP-UNI-04, CPP-EXC-07, CPP-EXC-13, CPP-EXC-14, CPP-TMP-08, CPP-TMP-09, CPP-UND-08, CPP-UND-09, CPP-NUM-09, CPP-NUM-11, CPP-CON-08, CPP-CON-11, CPP-CON-13, CPP-CON-17, CPP-CON-18, CPP-CON-22, CPP-IOS-01, CPP-IOS-02, CPP-IOS-06, CPP-IOS-08, CPP-IOS-09, CPP-IOS-10, CPP-SER-01, CPP-SER-02, CPP-SER-03, CPP-SER-04, CPP-SER-05, CPP-SER-06, CPP-SER-07, CPP-SER-09, CPP-CMD-02, CPP-SQL-01, CPP-SQL-02, CPP-CRY-02, CPP-CRY-03, CPP-CRY-04, CPP-CRY-05, CPP-CRY-06, CPP-CRY-07, CPP-TLS-01, CPP-TLS-02, CPP-TLS-03, CPP-SEC-03, CPP-NET-01, CPP-NET-02, CPP-NET-03, CPP-NET-04, CPP-NET-05, CPP-NET-06, CPP-NET-07, CPP-WIN-01, CPP-WIN-02, CPP-WIN-03, CPP-WIN-04, CPP-WIN-05, CPP-WIN-06, CPP-WIN-07, CPP-WIN-08, CPP-WIN-10, CPP-WIN-11, CPP-WIN-12, CPP-WIN-13, CPP-WIN-14, CPP-WIN-15, CPP-WIN-16, CPP-WIN-17, CPP-MAC-01, CPP-MAC-02, CPP-MAC-03, CPP-QTF-01, CPP-QTF-02, CPP-QTF-03, CPP-QTF-04, CPP-QTF-05, CPP-QTF-06, CPP-QTF-07, CPP-LIB-01, CPP-LIB-02, CPP-LIB-03, CPP-EMB-01, CPP-EMB-02, CPP-EMB-03, CPP-EMB-04, CPP-EMB-06, CPP-EMB-07, CPP-EMB-08, CPP-EMB-09, CPP-EMB-10, CPP-EMB-12, CPP-SAF-01, CPP-SAF-02, CPP-SAF-03, CPP-SAF-04, CPP-SAF-05, CPP-SAF-06, CPP-SAF-07, CPP-SAF-08, CPP-SAF-09, CPP-SAF-10, CPP-SAF-11, CPP-SAF-12, CPP-SAF-13, CPP-ACC-01, CPP-ACC-02, CPP-ACC-03, CPP-ACC-04, CPP-CTL-01, CPP-CTL-02, CPP-CTL-03, CPP-CTL-04, CPP-CTL-05, CPP-CTL-06, CPP-CTL-07, CPP-CTL-08, CPP-AIR-01, CPP-AIR-02, CPP-AIR-03, CPP-AIR-04, CPP-AIR-05, CPP-KRN-01, CPP-KRN-02, CPP-KRN-03, CPP-KRN-04, CPP-FFI-01, CPP-FFI-03, CPP-FFI-04, CPP-ABI-02, CPP-ABI-04, CPP-BLD-01, CPP-BLD-02, CPP-BLD-03, CPP-BLD-05, CPP-BLD-06, CPP-BLD-07, CPP-BLD-08, CPP-BLD-09, CPP-BLD-10, CPP-BLD-11, CPP-BLD-12, CPP-DIS-01, CPP-DIS-02, CPP-DIS-03, CPP-DIS-04, CPP-DIS-05, CPP-QLT-03, CPP-QLT-04, CPP-QLT-05, CPP-QLT-06, CPP-TCH-01, CPP-TCH-02, CPP-TCH-03, CPP-OLD-02, CPP-OLD-03, CPP-OLD-04, CPP-OLD-05, CPP-OLD-06, CPP-OLD-07, CPP-OLD-08, CPP-OLD-09, CPP-OLD-10, CPP-OLD-13, CPP-ANA-02, C-MEM-22, C-FMT-04, C-FIL-07, C-PRV-05, C-CRY-07, C-NET-05, C-CON-03, C-CON-07, C-LOG-08, C-EMB-06, C-KRN-01, C-KRN-04, C-FFI-02, C-DIS-01, C-BLD-07, C-BLD-08, C-SAF-08, C-QLT-02, C-WIN-01, C-WIN-02, C-WIN-05, C-WIN-06, C-WIN-07, C-WIN-08, C-WIN-09, C-WIN-10, C-WIN-13, C-WIN-14, C-MAC-01, C-MAC-02, C-MAC-04, C-MAC-05, C-MAC-06, C-MAC-07, C-MAC-08.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.
