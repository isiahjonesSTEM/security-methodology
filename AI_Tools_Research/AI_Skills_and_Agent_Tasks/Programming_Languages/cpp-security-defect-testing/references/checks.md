# Checks

The 481 checks the tools make by themselves: 385 for C++ (`CPP-`), and 96 carried in from the C skill (`C-`), because C++ programs use the C library, C arrays and C interfaces too. They are the fast part of the skill, not its scope: the full scope is `language-surface.md`.

"Inspection" means the line, build or compiled file settles the question and no test is needed.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.

## Ownership and memory

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-OWN-01 | new released with free(), or malloc released with delete (CWE-762) | Run the path under the address sanitizer | Release with the partner of what allocated it, or a smart pointer |
| CPP-OWN-02 | new[] released with delete, or new released with delete[] (CWE-762) | Run the path under the address sanitizer | std::vector, or std::unique_ptr<T[]> |
| CPP-OWN-03 | Object used after delete (CWE-416) | Run the path under the address sanitizer | One owner with std::unique_ptr, and end the use before it |
| CPP-OWN-04 | Object deleted twice (CWE-415) | Run both paths under the address sanitizer | One owner |
| CPP-OWN-05 | Two smart pointers made from the same raw pointer (CWE-415) | Let both go out of scope under the address sanitizer | Copy the shared_ptr, or make_shared once |
| CPP-OWN-06 | Smart pointer made from this, a reference or a local object (CWE-416) | Let it go out of scope under the address sanitizer | enable_shared_from_this, or no ownership |
| CPP-OWN-07 | Raw new with an early return or throw before the delete (CWE-401) | Take the error path under the leak checker | make_unique, or a member that owns it |
| CPP-OWN-08 | Result of release() is thrown away, so nobody frees the object (CWE-401) | Count the objects under the leak checker | reset(), or store the result |
| CPP-OWN-09 | Pointer from get() kept after its smart pointer is gone or was reset (CWE-416) | Reset the owner, then use it | Keep a shared_ptr or weak_ptr, or shorten the use |
| CPP-OWN-10 | shared_ptr objects point at each other in a circle and are never freed (CWE-401) | Drop all outside owners and count destructors | weak_ptr for the way back |
| CPP-OWN-11 | weak_ptr::lock() result used without a check (CWE-476) | Let the object die first | Test the result, then use that copy |
| CPP-OWN-12 | weak_ptr::expired() checked, then lock() or the object used; it can die in between (CWE-367) | Delete it between the two under the thread sanitizer | One lock(), and test its result |
| CPP-OWN-13 | shared_from_this() called in a constructor, or on an object no shared_ptr owns (CWE-665) | Create it that way and see bad_weak_ptr or a crash | A factory function that makes the shared_ptr first |
| CPP-OWN-14 | Smart pointer with the wrong deleter: array, file, handle or C library object (CWE-762) | Let it go out of scope under the address sanitizer | The right deleter as part of the type |
| CPP-OWN-15 | Memory allocated in one module and released in another with its own heap (CWE-762) | Run both modules built with different runtimes | Release in the module that allocated, or a shared allocator interface |
| CPP-OWN-16 | Array size for new[] from outside without a limit (CWE-131) | Pass a huge and a negative count | Check the range first, and catch std::bad_array_new_length |
| CPP-OWN-17 | Result of new compared with NULL; plain new throws, so the check never runs (CWE-690) | Inspection. Read the call | Handle std::bad_alloc, or new (std::nothrow) with a check |
| CPP-OWN-18 | new (std::nothrow) result used without a check (CWE-690) | Make the allocation fail | Check it |
| CPP-OWN-19 | Placement new into storage that is too small or not aligned (CWE-787) | Run under the undefined behavior sanitizer | alignas and a static_assert on size |
| CPP-OWN-20 | Object made with placement new is never destroyed, or destroyed twice (CWE-404) | Count constructor and destructor calls | std::destroy_at once, or std::optional |
| CPP-OWN-21 | Class has its own operator new without the matching operator delete (CWE-762) | Inspection. Read the class | Both, with the same forms |
| CPP-OWN-22 | delete through a void or incomplete type; the destructor does not run (CWE-404) | Count destructor calls | Delete where the type is complete |
| CPP-OWN-23 | Own allocator breaks the rules: unequal allocators, wrong alignment or wrong size on release (CWE-762) | Move and swap containers under the address sanitizer | Follow allocator_traits, and state the equality |
| CPP-OWN-24 | pmr container lives longer than its memory resource (CWE-416) | Destroy the resource first under the address sanitizer | Declare the resource before the container |
| CPP-OWN-25 | Secret stays in memory after std::string, vector or smart pointer releases it (CWE-14) | Search the freed memory in a test process | An allocator that clears, and no copies through std::string |
| CPP-OWN-26 | Type that needs more alignment than plain new gives, before C++17 (CWE-787) | Check the address under the undefined behavior sanitizer | C++17 aligned new, or an aligned allocator |
| CPP-OWN-27 | Own new_handler, terminate handler or replaced operator new breaks its duty: returns when it must not, or throws the wrong type (CWE-755) | Inspection. Read the function | What the standard asks of each |

## Lifetime of objects, references and views

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-LIF-01 | Reference, pointer or view to a local object returned (CWE-562) | Read the result after the call under the address sanitizer | Return by value |
| CPP-LIF-02 | string_view or span made from a temporary (CWE-416) | Read it on the next line under the address sanitizer | Keep the owner alive in a named variable |
| CPP-LIF-03 | c_str() or data() of a temporary string kept in a pointer (CWE-416) | Read it on the next line under the address sanitizer | Keep the string in a named variable |
| CPP-LIF-04 | string_view, span or reference kept in a class; the source can die first (CWE-416) | Destroy the source, then use the object | Own a copy, or document and enforce the lifetime |
| CPP-LIF-05 | Reference bound to an element of a temporary, or to what its member function returns; its life is not extended (CWE-416) | Read it under the address sanitizer | Store the whole object by value |
| CPP-LIF-06 | Range-based for over a function result that points into a temporary; safe only from C++23 on (CWE-416) | Build with the project's standard under the address sanitizer | Name the object before the loop |
| CPP-LIF-07 | Conditional operator or std::min, std::max returns a reference to a temporary (CWE-562) | Use the result later under the address sanitizer | Take the result by value |
| CPP-LIF-08 | initializer_list kept longer than the statement that made it (CWE-416) | Read it later under the address sanitizer | Copy into a container |
| CPP-LIF-09 | Proxy object, such as vector<bool> or an expression template, kept with auto (CWE-416) | Change the source and read the value | Name the real type |
| CPP-LIF-10 | Reference or pointer member used after the object was moved, copied or resized away (CWE-825) | Move the owner and use it | Refresh it in the move operations, or keep an index |
| CPP-LIF-11 | Object used before its constructor ran or after its destructor (CWE-824) | Run under the address sanitizer | Order the lifetimes, and no use in between |
| CPP-LIF-12 | Callback, timer or event still registered when the object is destroyed (CWE-416) | Destroy the object, then fire the event | Unregister in the destructor, or hold a weak_ptr |
| CPP-LIF-13 | Function returns a reference to an argument that may be a temporary (CWE-562) | Call it with a temporary under the address sanitizer | Return by value, or delete the overload for temporaries |
| CPP-LIF-14 | Object deletes itself (delete this) and is used afterward (CWE-416) | Follow the path under the address sanitizer | End the function at once, or move ownership outside |
| CPP-LIF-15 | View from ranges kept after its source changed or died (CWE-416) | Change the source under the address sanitizer | std::ranges::to or a copy |
| CPP-LIF-16 | Warning about a dangling reference or a returned local is turned off (CWE-562) | Inspection. Read why, and look at each place | Correct the lifetime, not the warning |

## Lambdas and callbacks

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-LAM-01 | Lambda captures a local by reference and runs after the function has returned (CWE-416) | Run it later under the address sanitizer | Capture by value, or move into the lambda |
| CPP-LAM-02 | Lambda captures this and is stored, queued or given to a thread (CWE-416) | Destroy the object first, then run it | Capture a weak_ptr or shared_ptr, or *this |
| CPP-LAM-03 | Lambda with [=] uses members: it captures the pointer this, not a copy (CWE-416) | Inspection. Read which names are members | Name each capture, or [*this] |
| CPP-LAM-04 | Default capture hides what a stored lambda keeps alive or shares (CWE-1126) | Inspection. Read the capture list | Name each capture |
| CPP-LAM-05 | Lambda given to several threads changes what it captured by reference (CWE-362) | Run it under the thread sanitizer | A lock, an atomic, or one result for each thread |
| CPP-LAM-06 | Empty std::function or function pointer is called (CWE-476) | Leave it empty and call | Test it, or give a default |

## Coroutines

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-COR-01 | Coroutine takes a reference, view or this that can die while it is suspended (CWE-416) | Destroy the argument before it resumes | Take parameters by value |
| CPP-COR-02 | Coroutine written as a lambda with captures; the lambda dies before it resumes (CWE-416) | Resume it after the lambda is gone | Pass what it needs as parameters |
| CPP-COR-03 | Coroutine handle destroyed twice, resumed after the end, or never destroyed (CWE-415) | Follow each path under the address sanitizer | One owner type for the handle |
| CPP-COR-04 | Lock held over co_await; another thread can release it (CWE-667) | Resume on another thread under the thread sanitizer | Release before co_await, or a lock made for coroutines |
| CPP-COR-05 | Exception in a coroutine is lost because unhandled_exception does nothing (CWE-248) | Throw in the body and look at the caller | Store it and throw it again in the caller |

## Containers and iterators

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-ITR-01 | Iterator, pointer or reference used after the container grew, shrank or was cleared (CWE-416) | Force it to grow under the address sanitizer | Take it again, or use an index |
| CPP-ITR-02 | Element erased in a loop and the old iterator used again (CWE-416) | Erase neighbors under the address sanitizer | it = c.erase(it), or std::erase_if |
| CPP-ITR-03 | Container changed inside a range-based for over it (CWE-416) | Run it under the address sanitizer | Collect first, change afterward |
| CPP-ITR-04 | end() read, or a search result used without comparing it with end() (CWE-125) | Search for something that is not there | Compare with end() first |
| CPP-ITR-05 | operator[] with an index from outside; it checks nothing (CWE-129) | Pass the size, a very large and a negative index | Check it, at(), or a hardened library |
| CPP-ITR-06 | Iterators of two different containers in one range (CWE-1024) | Run with the debug library | Both from the same container |
| CPP-ITR-07 | std::copy, transform or merge writes into a target with too little room (CWE-787) | Give a longer source under the address sanitizer | back_inserter, or check the size first |
| CPP-ITR-08 | reserve() used as if it were resize(); elements do not exist yet (CWE-787) | Write by index under the address sanitizer | resize(), or push_back |
| CPP-ITR-09 | front(), back(), pop or top on an empty container (CWE-125) | Call it empty | Test empty() first |
| CPP-ITR-10 | Three-iterator std::equal, mismatch or is_permutation with a shorter second range (CWE-125) | Pass a shorter range under the address sanitizer | The four-iterator form |
| CPP-ITR-11 | map[key] inserts an element when it only should look (CWE-670) | Look for an unknown key and count elements | find(), contains() or at() |
| CPP-ITR-12 | std::remove without erase leaves the old elements behind (CWE-561) | Count the elements afterward | std::erase, or erase(remove(...), end()) |
| CPP-ITR-13 | Range of a container inserted into or assigned to the same container (CWE-416) | Force it to grow under the address sanitizer | Copy the range first |
| CPP-ITR-14 | size() - 1 on an empty container wraps to a huge number (CWE-191) | Pass an empty container | Test empty(), or std::ssize |
| CPP-ITR-15 | Iterator moved past the end with + or std::advance (CWE-823) | Run with the debug library | Compare the distance first |
| CPP-ITR-16 | Key of a set or map changed after insertion, through mutable or a pointer (CWE-664) | Change it, then search | extract(), change, insert |

## Algorithms, ordering and hashing

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-ALG-01 | Comparison for sort, set or map is not a strict order (uses <=, or NaN) (CWE-697) | Sort many equal values under the address sanitizer | Use <, and one rule for NaN |
| CPP-ALG-02 | Hash and equality of a key do not agree (CWE-697) | Insert equal keys and count them | Both from the same members |
| CPP-ALG-03 | binary_search, lower_bound or merge on data that is not sorted the same way (CWE-697) | Pass unsorted data | Sort with the same comparison first |
| CPP-ALG-04 | std::accumulate with an int start value adds doubles or 64-bit values (CWE-682) | Sum values that need more room | Start with the right type |
| CPP-ALG-05 | Parallel algorithm changes shared data in its function (CWE-362) | Run under the thread sanitizer | std::reduce with a pure function, or atomics |
| CPP-ALG-06 | Function object with state gives different results because algorithms copy it (CWE-670) | Compare the state afterward | std::ref, or a lambda with outside state |

## Text

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-STR-01 | data() of a string_view passed to a function that needs a terminator (CWE-170) | Pass a part of a longer text | Make a std::string first |
| CPP-STR-02 | std::string or string_view made from a pointer that can be NULL (CWE-476) | Pass NULL | Check first |
| CPP-STR-03 | std::string changed through c_str(), or data() written past size() (CWE-787) | Run under the address sanitizer | resize() first, then write only size() characters |
| CPP-STR-04 | Text with a zero byte is cut at the border between std::string and C functions (CWE-626) | Pass allowed\0rest and compare both sides | Refuse zero bytes at the input |
| CPP-STR-05 | cin >> char array without a width (CWE-120) | Type a word longer than the array | std::string, or a width; C++20 checks arrays |
| CPP-STR-06 | find() result npos used as a position or length (CWE-125) | Search for something that is not there | Compare with npos first |
| CPP-STR-07 | stoi, stod or strtod accepts text after the number, or a stream extraction is not checked (CWE-20) | Pass 12abc, an empty text and a huge number | std::from_chars, and check the end and the error |
| CPP-STR-08 | Narrow, wide and UTF-8 text mixed or converted without an error check (CWE-176) | Pass text outside of ASCII and broken UTF-8 | One encoding inside, and checked conversion at the border |
| CPP-STR-09 | std::vformat, fmt::runtime or printf style format from a variable (CWE-134) | Inspection. Read where the format comes from | A format string fixed in the source |
| CPP-STR-10 | std::regex on text from outside: stack and time grow without a limit (CWE-1333) | Pass long repeated text with a time limit | A length limit, or an engine with linear time |
| CPP-STR-11 | Number assigned or added to a std::string becomes one character (CWE-704) | Read the text afterward | std::to_string or std::format |
| CPP-STR-12 | Text compared with < or sorted as if by language, or by a locale that changes (CWE-697) | Compare in two locales | State the rule, and use it on both sides |

## Classes, constructors and copying

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-CLS-01 | Class owns memory or a handle and has no copy operations of its own (CWE-415) | Copy it and let both go under the address sanitizer | Members that own themselves, or delete the copy operations |
| CPP-CLS-02 | Destructor, copy or move written without the others (rule of three or five) (CWE-1098) | Inspection. Read the class | All five, = default, or none |
| CPP-CLS-03 | Copy assignment releases its own data before it copies from itself (CWE-416) | Assign the object to itself under the address sanitizer | Copy and swap |
| CPP-CLS-04 | Member is not set in every constructor (CWE-908) | Read it under the memory checker | A default value where the member is declared |
| CPP-CLS-05 | Members listed in another order than declared; one uses another before it is set (CWE-908) | Read it under the memory checker | Same order, and turn on -Wreorder |
| CPP-CLS-06 | Copy, move, swap or comparison forgets a member or the base class (CWE-665) | Change each member and compare | = default, or name every member |
| CPP-CLS-07 | memset, memcpy or ZeroMemory on an object that is not trivial; it destroys its hidden parts (CWE-908) | Run it, then call a virtual function | Constructors and assignment; static_assert is_trivially_copyable |
| CPP-CLS-08 | memcmp or a hash over a struct also reads padding bytes (CWE-697) | Compare two equal objects made in different ways | Compare member by member, or defaulted == |
| CPP-CLS-09 | Constructor with one argument converts silently because it is not explicit (CWE-704) | Pass a wrong type and see that it compiles | explicit |
| CPP-CLS-10 | Conversion operator turns an object into bool or a number where nobody expects it (CWE-704) | Compare two different objects | explicit operator |
| CPP-CLS-11 | Public function returns a writable reference or handle to private data (CWE-495) | Inspection. Read the return type | const reference, or a copy |
| CPP-CLS-12 | Overloaded &&, \|\| or comma loses its order of evaluation (CWE-480) | Inspection. Read the class | Do not overload them |
| CPP-CLS-13 | const member function changes shared data through mutable, a cast or a pointer (CWE-820) | Inspection. Read the function | Remove it, or a mutex as the mutable member |
| CPP-CLS-14 | Copy constructor or assignment changes the object it copies from (CWE-573) | Copy twice and compare | const parameter, or a move |
| CPP-CLS-15 | Static or thread_local member set up again, or never (CWE-665) | Create two objects and compare | One place, constinit where possible |
| CPP-CLS-16 | Aggregate or designated initializer leaves a security or safety field at zero without notice (CWE-1188) | Leave it out and read it | A constructor that demands it |
| CPP-CLS-17 | Handler of a constructor or destructor function-try-block uses members that are already gone (CWE-908) | Inspection. Read the handler | No members in that handler |

## Moving objects

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-MOV-01 | Object used after std::move (CWE-672) | Read it afterward; clang-tidy bugprone-use-after-move finds many | Give it a new value first, or do not move |
| CPP-MOV-02 | Move operation leaves the old object pointing at what it gave away (CWE-415) | Destroy both under the address sanitizer | std::exchange(other.p, nullptr) |
| CPP-MOV-03 | Move operation is not noexcept, so containers copy, or lose elements when it throws (CWE-460) | Inspection. static_assert is_nothrow_move_constructible | noexcept |
| CPP-MOV-04 | std::forward or std::move used twice on the same argument, or in a loop (CWE-672) | Look at the second use | Only in the last use |
| CPP-MOV-05 | std::move on a const object or on a return value: it copies, or stops the compiler from saving the copy (CWE-1176) | Inspection. Read the types | Remove it |
| CPP-MOV-06 | Object moved from in one argument and read in another argument of the same call (CWE-672) | Build with two compilers | Separate statements |

## Inheritance, virtual functions and casts

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-POL-01 | Object deleted through a base class without a virtual destructor (CWE-1079) | Delete it through the base under the address sanitizer | Virtual, or protected and not virtual |
| CPP-POL-02 | static_cast to a derived class from an object of another class (CWE-843) | Pass the wrong class under -fsanitize=vptr | dynamic_cast with a check, or a tag that is checked |
| CPP-POL-03 | dynamic_cast result used without a check for NULL (CWE-476) | Pass another class | Check it, or cast to a reference and catch |
| CPP-POL-04 | reinterpret_cast or C cast between types that are not related (CWE-843) | Run under the undefined behavior sanitizer | std::bit_cast, memcpy, or a real conversion |
| CPP-POL-05 | const_cast or C cast removes const and the object is changed (CWE-704) | Change a const object under the sanitizers | Remove const at the source |
| CPP-POL-06 | Virtual function called in a constructor or destructor; the derived one does not run (CWE-573) | See which one runs | Call it after construction, from a factory |
| CPP-POL-07 | Object sliced: derived object copied into a base by value (CWE-665) | Compare it afterward | Reference, pointer, or delete the copy of the base |
| CPP-POL-08 | Array of derived objects used through a base pointer (CWE-787) | Step to the second element under the address sanitizer | A container of pointers, or std::span of the derived type |
| CPP-POL-09 | Function meant to override does not: signature, const or default argument differs (CWE-573) | Inspection. Write override and compile | override on every one, and final where it ends |
| CPP-POL-10 | Default argument of a virtual function differs in the derived class (CWE-573) | Call through both types | No default arguments on virtual functions |
| CPP-POL-11 | Derived function hides the overloads of the base (CWE-573) | Call the hidden one | using Base::name |
| CPP-POL-12 | Pure virtual function called during construction or destruction (CWE-476) | Run it and see the process stop | No calls before the object is complete |
| CPP-POL-13 | Diamond inheritance without virtual base: two copies of the same state (CWE-1055) | Inspection. Read the class tree | Virtual base, or composition |
| CPP-POL-14 | Built without type information (-fno-rtti) and casts rely on an unchecked tag (CWE-843) | Inspection. Read the build and the tag | A checked tag that outsiders cannot set |
| CPP-POL-15 | Type tag or pointer in a message, file or shared memory selects the class or function (CWE-822) | Change the tag | Fixed table with a range check |
| CPP-POL-16 | Pointer to member used on a class that does not have it, or offsetof on a type where it is not valid (CWE-843) | Inspection. Read both types | The right class; standard layout types only |

## Union, variant, optional, expected and enum

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-UNI-01 | Union member read that was not the last one written (CWE-843) | Run under the sanitizers, and compare compilers | std::variant, or std::bit_cast |
| CPP-UNI-02 | std::get on a variant, any or expected without a check; it throws, or is undefined (CWE-248) | Put another type in | std::visit, get_if, or has_value |
| CPP-UNI-03 | optional or expected read with * or -> without a check (CWE-476) | Leave it empty under a hardened library | has_value() first, or value_or() |
| CPP-UNI-04 | variant without a value after an exception (valueless_by_exception) is not handled (CWE-754) | Throw in an assignment | Handle it, or types that do not throw |
| CPP-UNI-05 | Number from outside cast to an enum without a range check (CWE-704) | Pass a value outside the list | Check before the cast, and a default in each switch |

## Exceptions and errors

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-EXC-01 | Exception leaves a destructor, or a function marked noexcept, and ends the process (CWE-248) | Throw inside and see terminate | Catch inside, and report it another way |
| CPP-EXC-02 | Exception leaves main, a thread, a task or an interrupt with nobody to catch it (CWE-248) | Throw there and see which state the outputs keep | One outermost handler for each thread that reaches the safe state |
| CPP-EXC-03 | Exception crosses into C code, a callback, a plug-in or another module (CWE-248) | Throw through the C caller | Catch at the border, and return an error code |
| CPP-EXC-04 | catch (...) or an empty handler hides the error and goes on (CWE-390) | Inspection. Read the handler | Handle, report, or throw again |
| CPP-EXC-05 | Exception caught by value and cut to its base class (CWE-755) | Inspection. Read the catch | Catch by const reference |
| CPP-EXC-06 | Base class caught before the derived class, so the second handler never runs (CWE-755) | Inspection. Read the order | Derived first |
| CPP-EXC-07 | throw e instead of throw; loses the real type (CWE-755) | Inspection. Read the handler | throw; |
| CPP-EXC-08 | Exception between two steps leaves the object half changed or a resource open (CWE-460) | Throw at each step and check the state | Prepare first, then change with steps that do not throw |
| CPP-EXC-09 | Exception between lock() and unlock() keeps the lock (CWE-667) | Throw between them, then try the lock | std::scoped_lock or lock_guard |
| CPP-EXC-10 | Error code, expected or [[nodiscard]] result is ignored (CWE-252) | Make the call fail | Check it |
| CPP-EXC-11 | Built without exceptions (-fno-exceptions), and library calls that would throw now end the process (CWE-733) | Make one fail in that build | Calls with error codes, and a defined end that reaches the safe state |
| CPP-EXC-12 | Old dynamic exception specification, throw(X): anything else ends the process. Removed in C++17 (CWE-248) | Inspection. Read the declaration | noexcept, or nothing |
| CPP-EXC-13 | assert, contract or library hardening check stops the process for data that comes from outside (CWE-617) | Send the bad value and look at the outputs | Check in normal code, and define the state after a stop |
| CPP-EXC-14 | what() text or an internal path is sent to the other side (CWE-209) | Inspection. Read the handler | Short text outside, details in the log |
| CPP-EXC-15 | Constructor throws after it took a raw resource; the destructor does not run (CWE-460) | Throw there under the leak checker | Members that own themselves |
| CPP-EXC-16 | exit, abort, quick_exit or terminate called in the middle: destructors and safe states are skipped (CWE-705) | Call it and read the outputs | Return to one place that ends in order |
| CPP-EXC-17 | setjmp and longjmp jump over objects with destructors, or a C library does (CWE-758) | Jump and count destructor calls | Exceptions or error codes; a border around the library |
| CPP-EXC-18 | Exception thrown before main starts, from a global object (CWE-248) | Make it fail there | noexcept setup, or a function called in main |
| CPP-EXC-19 | Exception type whose copy can throw (CWE-460) | Inspection. Read its members | Members that copy without throwing |
| CPP-EXC-20 | Function marked [[noreturn]] returns on some path (CWE-394) | Inspection. Read each path | Remove the mark, or end on each path |

## Templates, concepts and macros

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-TMP-01 | Forwarding constructor or template takes the place of the copy constructor (CWE-704) | Copy a non-const object and see which one runs | Constrain it with a concept or enable_if |
| CPP-TMP-02 | Specialization is declared in one file only, so two files use different code (one definition rule) (CWE-758) | Build with link time checks (-Wodr) and compare | Declare it beside the template |
| CPP-TMP-03 | Specialization or overload added to namespace std that is not allowed (CWE-758) | Inspection. Read the namespace | Own type, or an allowed customization point |
| CPP-TMP-04 | Unqualified call finds a function of another namespace through its arguments (CWE-628) | Look at which one is called | Qualify the call |
| CPP-TMP-05 | C style variadic function gets an object that is not trivial (CWE-704) | Inspection. Read the arguments | Variadic template |
| CPP-TMP-06 | Function-like macro where a constexpr function, template or constant fits (CWE-783) | Inspection. Expand it | constexpr function or inline constant |
| CPP-TMP-07 | Concept or requires clause that checks nothing (CWE-573) | Inspection. Read it | State every operation the template uses, and its meaning |
| CPP-TMP-08 | Template depth or number of instances makes the build slow or the program too large for the device (CWE-1121) | Inspection. Read the map file | Common code in a function without template |
| CPP-TMP-09 | Default argument, constexpr or if constexpr branch differs by type and one branch is never tested (CWE-670) | Instantiate each branch | One test for each branch |

## Undefined behavior and order of setup

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-UND-01 | Global object uses a global of another file before it is set up (static order) (CWE-758) | Link in another order | Function with a static local, or constinit |
| CPP-UND-02 | Global object used after its destructor at the end of the program (CWE-758) | Use it from a thread or a later destructor | End threads first, or never destroy it on purpose |
| CPP-UND-03 | Class, inline function or template defined differently in two files (CWE-758) | Build with -Wodr and link time optimization | One header, and unnamed namespaces for local types |
| CPP-UND-04 | Two changes, or a change and a read, in one expression without an order (CWE-758) | Build with two compilers and standards | Separate statements |
| CPP-UND-05 | Function that returns a value reaches its end without return (CWE-394) | Take that path with optimization on | Return on each path, and -Werror=return-type |
| CPP-UND-06 | Variable read before it has a value. Undefined up to C++23; the C++26 draft gives it a wrong but defined value (CWE-457) | Run under the memory checker | Give it a value where it is declared |
| CPP-UND-07 | Endless loop without an effect; the compiler may remove it (CWE-835) | Build with optimization and look | An atomic or volatile access in the loop |
| CPP-UND-08 | std::unreachable, assume or __builtin_unreachable is reached with real data (CWE-733) | Send the case | Check first, and refuse |
| CPP-UND-09 | Null pointer test on this or a reference; the compiler removes it (CWE-476) | Look at the optimized code | Check before the call |
| CPP-UND-10 | Reserved name, or a lifetime rule broken by std::launder or start_lifetime_as used wrongly (CWE-758) | Inspection. Read the line | Own names, and trivial types only |
| CPP-UND-11 | Declaration that is read as a function: Type name(); or Type a(Other()); (CWE-1164) | Inspection. Read the line | Braces {} |
| CPP-UND-12 | Unnamed namespace, static data or non-inline variable in a header: each file gets its own copy (CWE-758) | Inspection. Read the header | inline variable, or a source file |
| CPP-UND-13 | Side effect inside sizeof, decltype, noexcept or typeid that never happens, or happens when not expected (CWE-1164) | Inspection. Read the operand | Do the work before |
| CPP-UND-14 | C function pointer or callback with C++ linkage, or va_start on a reference or promoted type (CWE-758) | Inspection. Read the declaration | extern "C", and allowed types |

## Numbers, sizes, time and units

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-NUM-01 | Value cut or its sign changed in a conversion between types (CWE-197) | Pass the first value that does not fit | Braces {}, a checked conversion, or std::in_range |
| CPP-NUM-02 | Signed and unsigned compared or mixed; -1 becomes huge (CWE-195) | Pass -1 | std::cmp_less, or one signedness |
| CPP-NUM-03 | Size or index from outside calculated with an overflow (CWE-190) | Pass the largest value under the sanitizer | Checked arithmetic before use |
| CPP-NUM-04 | Shift by a negative or too large amount (CWE-1335) | Run under the undefined behavior sanitizer | Check the amount, or std::rotl |
| CPP-NUM-05 | Division or remainder by zero, or smallest value by -1 (CWE-369) | Pass 0 and -1 | Check first |
| CPP-NUM-06 | NaN or infinity passes a range check, clamp, min or max (CWE-754) | Pass NaN and see which value comes out | std::isfinite first |
| CPP-NUM-07 | Floating point used as counter, key, money or for exact equality (CWE-1339) | Add 0.1 many times | Integers, or a stated tolerance |
| CPP-NUM-08 | Integer division or overflow happens before the result becomes a wider or real number (CWE-681) | Compute one case by hand | Convert one operand first |
| CPP-NUM-09 | std::chrono durations or clocks mixed: wall clock for a timeout, count() without its unit (CWE-682) | Set the clock back during a wait | steady_clock, and duration types up to the last line |
| CPP-NUM-10 | Bit field, enum or struct layout taken as given in messages or registers (CWE-188) | Compare on two compilers | Fixed width types, and pack each field by code |
| CPP-NUM-11 | Byte order not converted, or converted twice (CWE-198) | Exchange with a machine of the other order | std::endian and std::byteswap in one place |
| CPP-NUM-12 | Plain numbers carry units, and two of them are mixed (CWE-682) | Compute one known case by hand | Unit types, or the unit in each name |

## Threads, locks, atomics and tasks

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-CON-01 | Data shared by threads without a lock or atomic (CWE-362) | Run both under the thread sanitizer | A lock that belongs to the data, or std::atomic |
| CPP-CON-02 | std::thread destroyed while still joinable ends the process (CWE-248) | Leave by an exception | std::jthread, or join on each path |
| CPP-CON-03 | Detached thread uses objects that are already gone (CWE-416) | End the owner first under the thread sanitizer | join, or shared ownership |
| CPP-CON-04 | Two locks taken in different order (CWE-833) | Run both paths at once | One std::scoped_lock with both, or a fixed order |
| CPP-CON-05 | lock_guard without a name, or unique_lock declared as a function: nothing is locked (CWE-667) | Inspection. Read the line | Name it, and [[nodiscard]] warnings on |
| CPP-CON-06 | condition_variable wait without a condition; wakes up without a reason or misses the signal (CWE-667) | Signal before the wait | wait with a predicate, and change the state under the lock |
| CPP-CON-07 | Double checked locking or lazy setup without atomic or call_once (CWE-609) | Run many threads under the thread sanitizer | Static local variable, or std::call_once |
| CPP-CON-08 | Several atomic operations that have to be one (CWE-362) | Run them side by side | compare_exchange, or a lock |
| CPP-CON-09 | Weak memory order without a proof; works on x86 and fails on Arm (CWE-820) | Run on an Arm target, or a model checker | seq_cst, or acquire and release with a comment |
| CPP-CON-10 | volatile used to share data between threads (CWE-667) | Inspection. Read the users | std::atomic |
| CPP-CON-11 | shared_ptr object itself read and written by two threads (CWE-820) | Run under the thread sanitizer | std::atomic<std::shared_ptr>, or a lock |
| CPP-CON-12 | Callback, virtual or outside function called while a lock is held (CWE-833) | Let it call back | Copy what it needs, unlock, then call |
| CPP-CON-13 | Result of std::async thrown away: it waits, so work is not parallel; or a promise nobody fulfills (CWE-667) | Measure the time | Keep the future, and one owner of the promise |
| CPP-CON-14 | Thread for each request, or a queue without a limit (CWE-400) | Send many requests | A pool, and a queue with a limit that says what is dropped |
| CPP-CON-15 | Signal handler uses C++ objects, allocation, locks or streams (CWE-828) | Inspection. Read the handler | A lock-free atomic flag only |
| CPP-CON-16 | Recursive or shared lock upgraded or taken again by the same thread (CWE-833) | Take that path | Split the function: one part that expects the lock |
| CPP-CON-17 | Compare and swap sees the same pointer again after it was reused (ABA) (CWE-672) | Reuse the address in a test | Counter beside the pointer, or hazard pointers |
| CPP-CON-18 | Stop request, timeout or cancel is not checked, so the thread never ends (CWE-691) | Ask it to stop and measure | std::stop_token, and waits with a limit |
| CPP-CON-19 | Mutex, condition variable or barrier destroyed while a thread still holds or waits on it (CWE-667) | End the owner first under the thread sanitizer | Join first |
| CPP-CON-20 | Neighbor bit fields, or vector<bool> elements, changed by two threads (CWE-362) | Run under the thread sanitizer | Own variables, or one lock |
| CPP-CON-21 | notify_one wakes a thread that cannot use the signal, and the right one keeps waiting (CWE-667) | Two kinds of waiting threads | notify_all, or one condition variable for each kind |
| CPP-CON-22 | thread_local or static state used by tasks that move between threads (pools, fibers, coroutines) (CWE-362) | Move the task to another thread | Pass the state along |

## Files and streams

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-IOS-01 | Stream state not checked after reading, writing or opening (CWE-252) | Give an unreadable or cut file | Check the stream, or turn on its exceptions |
| CPP-IOS-02 | while (!in.eof()) handles the last value twice or never ends (CWE-835) | Give a file with bad text | while (in >> value) |
| CPP-IOS-03 | std::filesystem::exists, then open: it can change in between (CWE-367) | Swap the file for a link | Open, then ask the open file |
| CPP-IOS-04 | Path from outside opened without keeping it in its folder; joined with / an absolute path replaces the folder (CWE-22) | Pass an absolute path and ../ | weakly_canonical, then compare with the allowed folder |
| CPP-IOS-05 | File made by a stream gets the default rights, or shared memory is open to all (CWE-732) | Inspection. Read the rights of the file | Set permissions before anything secret is written |
| CPP-IOS-06 | File written in place; a stop in the middle leaves half of it (CWE-459) | Stop the program during the write | New file, flush, then rename |
| CPP-IOS-07 | Temporary file name made by hand or with tmpnam (CWE-377) | Create the name first | mkstemp or the function of the system |
| CPP-IOS-08 | read() and gcount() not compared; missing bytes are used as data (CWE-252) | Cut the file short | Use gcount() |
| CPP-IOS-09 | Stream format state (hex, precision, locale) stays changed and alters later output (CWE-459) | Print a number afterward | std::format, or restore the state |
| CPP-IOS-10 | remove_all, copy or recursive iterator follows links out of the folder (CWE-59) | Place a link in the folder | Do not follow links, and compare the real path |
| CPP-IOS-11 | File stream read and written in turn without a seek or flush between (CWE-758) | Read back what was written | Seek between them |
| CPP-IOS-12 | Result of close or flush never looked at; a full disk is not noticed (CWE-775) | Fill a small test disk | flush and check before the rename |

## Messages, parsers and stored objects

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-SER-01 | Object restored from outside data chooses its own class (Boost, Cereal, MFC CArchive, QDataStream) (CWE-502) | Send another registered class | Fixed message types, and no pointers in the data |
| CPP-SER-02 | Length, count or nesting read from the data without a limit (CWE-1284) | Send the largest count and deep nesting | Compare with the bytes left, before resize or reserve |
| CPP-SER-03 | Struct laid over received bytes with a cast (CWE-125) | Send too few bytes at an odd address under the sanitizers | Read field by field, with the bytes left |
| CPP-SER-04 | Protobuf, FlatBuffers, JSON or CBOR result used without the check that it is complete and in range (CWE-20) | Leave a field out and send wrong types | Verifier first, then own range checks |
| CPP-SER-05 | XML reader loads outside entities (Xerces-C++, MSXML, Qt, libxml2) (CWE-611) | Document that names a marker file | Turn off entities and DTD |
| CPP-SER-06 | XML, JSON or archive grows or nests without a limit (CWE-776) | Send nested data and a small file that unpacks huge | Limits for depth, size and ratio |
| CPP-SER-07 | Two parsers read the same message differently: duplicate names, big numbers, comments (CWE-436) | Send both forms to both sides | One parser, and refuse what is unclear |
| CPP-SER-08 | Bytes sent out contain padding or memory that was never set (CWE-908) | Search the message for old bytes | Write field by field |
| CPP-SER-09 | Saved state, recipe or project file loaded without a check that it is whole and from the right source (CWE-354) | Change one byte | Checksum for faults, signature for changes on purpose |

## Commands and programs

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-CMD-01 | Shell command built from text (std::system, popen, boost::process with shell) (CWE-78) | Input with a separator that creates a marker file | Start the program with a list of arguments |
| CPP-CMD-02 | Program or library loaded by a name only or a relative path (CWE-426) | Put a marker first in the search path | Full path, and checks of the signature |

## Databases

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-SQL-01 | SQL built with +, std::format or a stream (ODBC, ADO, OCI, SOCI, Qt, MFC) (CWE-89) | Input with a quote, on a temporary database | Bound values; pass the statement to the SQL skill |
| CPP-SQL-02 | Transaction left open when an exception passes (CWE-404) | Throw between begin and commit | An object that rolls back in its destructor |

## Cryptography

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-CRY-01 | Secret from std::mt19937, rand or a fixed seed (CWE-338) | Seed twice and compare | The random source of the system |
| CPP-CRY-02 | std::random_device trusted; some old toolchains return the same numbers (CWE-330) | Inspection. Run it twice on the target | The random source of the system |
| CPP-CRY-03 | Weak algorithm or mode (OpenSSL, Crypto++, Botan, CryptoAPI, Qt) (CWE-327) | Inspection. Read the call and its use | AES-GCM or ChaCha20-Poly1305, SHA-256 or better, Argon2 |
| CPP-CRY-04 | Key, vector or salt written in the source (CWE-321) | Inspection. Read the line | Protected storage, and new random values |
| CPP-CRY-05 | Secret compared with == or memcmp (CWE-208) | Compare work for early and late differences | Constant time compare |
| CPP-CRY-06 | Result of a cryptographic call ignored, or an exception swallowed (CWE-252) | Make it fail | Stop |
| CPP-CRY-07 | Same nonce or counter used again with the same key (CWE-323) | Record nonces over restarts | Counter that survives a restart, or a mode made for it |

## TLS and certificates

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-TLS-01 | Certificate check off (Boost.Asio verify_none, Qt ignoreSslErrors, libcurl, OpenSSL, WinHTTP) (CWE-295) | Inspection. Confirm with a self-signed server | Check it, with the right CA |
| CPP-TLS-02 | Host name not checked (CWE-297) | Inspection. Confirm with a certificate of another name | host_name_verification, SSL_set1_host |
| CPP-TLS-03 | Old protocol version allowed (CWE-327) | Inspection. Confirm with an old client | TLS 1.2 or newer |

## Secrets

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-SEC-01 | Password, key or token written in the source, resource file or project (CWE-798) | Inspection. Read the line | Replace the secret, then load it from protected storage |
| CPP-SEC-02 | Built-in account or back door (CWE-798) | Inspection. Read the comparison | Remove it |
| CPP-SEC-03 | Password in plain text in registry, INI, XML or settings file (CWE-522) | Inspection. Read the storage code | DPAPI, keychain or a secret store |

## Network and serial input

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-NET-01 | Clear text protocol (CWE-319) | Inspection. Read the address | A protected version or conduit |
| CPP-NET-02 | Service listens on every interface (CWE-1327) | Inspection. Read the bind | The interface that needs it |
| CPP-NET-03 | Partial read or write not handled (read_some, async_read_some, recv) (CWE-130) | Send in small pieces | Read until complete, with a limit |
| CPP-NET-04 | No time limit or no limit on connections (CWE-400) | Connect and stay silent | A timer on each connection, and a limit |
| CPP-NET-05 | Buffer or session freed while an asynchronous operation still uses it (CWE-416) | Close during the read under the address sanitizer | shared_ptr held by the handler |
| CPP-NET-06 | Size, type or index from a message used unchecked (CWE-1284) | Largest value, zero and unknown type | Compare with what arrived |
| CPP-NET-07 | Message can be recorded and sent again (CWE-294) | Send the same one twice | Counter or time inside of the signed part |

## Windows: COM, DCOM, ATL, MFC, C++/CLI, WinRT

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-WIN-01 | COM reference counted wrong: missing or extra AddRef or Release (CWE-911) | Count under the page heap or address sanitizer | CComPtr, com_ptr or ComPtr, and no Release by hand |
| CPP-WIN-02 | COM pointer cast instead of asked with QueryInterface (CWE-843) | Pass another object | QueryInterface, and check the HRESULT |
| CPP-WIN-03 | HRESULT tested like a bool, or S_FALSE taken as success (CWE-253) | Inspection. Read the test | SUCCEEDED, FAILED, or the exact value |
| CPP-WIN-04 | BSTR, VARIANT or SAFEARRAY released with the wrong function or by two owners (CWE-762) | Run under the page heap | CComBSTR, _variant_t, and one owner |
| CPP-WIN-05 | VARIANT used without looking at vt (CWE-843) | Send another type | Check vt, or VariantChangeType |
| CPP-WIN-06 | COM object used from another apartment without marshaling (CWE-662) | Call from a second thread | Marshal, or an agile reference |
| CPP-WIN-07 | DCOM or COM server open to everyone, or without authentication (OPC DA) (CWE-284) | Inspection. Read CoInitializeSecurity and the registry | Named accounts, packet integrity or privacy |
| CPP-WIN-08 | ActiveX control marked safe for scripting reaches files, commands or the process (CWE-749) | Inspection. Read its interfaces | Remove the mark, or the function |
| CPP-WIN-09 | Exception leaves a COM method, window procedure or callback (CWE-248) | Throw inside | Catch, and return an HRESULT |
| CPP-WIN-10 | ATL persistence and OleLoadFromStream accept classes from outside (ATL 7.1 and older) (CWE-843) | Inspection. Read the version and the macros | Newer ATL, rebuild, and limit the classes |
| CPP-WIN-11 | MFC CString::GetBuffer without ReleaseBuffer, or with too little room (CWE-787) | Write to the end under the page heap | CStringA::Preallocate forms, or std::string |
| CPP-WIN-12 | MFC message map handler with the wrong signature (CWE-704) | Inspection. Compare with the macro | static_cast is checked by newer MFC; correct the signature |
| CPP-WIN-13 | Size in bytes given where characters are expected, or TCHAR code built both ways (CWE-805) | Text that fills the buffer in the Unicode build | std::size |
| CPP-WIN-14 | DLL or COM server loaded from a folder that others can write (CWE-426) | Inspection. Read the path and its rights | Full path, SetDefaultDllDirectories, and signature check |
| CPP-WIN-15 | __try catches access violations and goes on, or C++ cleanup is skipped (/EHsc) (CWE-755) | Inspection. Read the handler and the build | Let it stop, and record it |
| CPP-WIN-16 | Named pipe, shared memory, mutex or service open to everyone (CWE-284) | Inspection. Read the access list | An access list with the accounts that need it |
| CPP-WIN-17 | WinRT or C++/CLI border: pin, GC handle or finalizer used wrongly (CWE-664) | Inspection. Read the border | SafeHandle, pin_ptr for the call only |
| CPP-WIN-18 | HANDLE, GDI object or window leaks (CWE-404) | Count handles over many runs | unique_handle, CAutoPtr or wil |

## macOS and iOS

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-MAC-01 | XPC or Mach service in C++ accepts every client (CWE-306) | Connect from another program on a test Mac | Code signing requirement for the peer |
| CPP-MAC-02 | IOKit or DriverKit user client checks no size or index (CWE-782) | Send wrong sizes on a test Mac | Dispatch table with sizes, and checks in each method |
| CPP-MAC-03 | Objective-C++ border: ARC and C++ owners disagree (CWE-911) | Inspection. Read the bridge casts | One owner on each side |

## Qt and QML

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-QTF-01 | QObject deleted while a signal, timer or queued call still points at it (CWE-416) | Delete it, then run the event loop | deleteLater, and a context object in each connect |
| CPP-QTF-02 | QObject with a parent also owned by a smart pointer or the stack (CWE-415) | Let both go under the address sanitizer | One owner |
| CPP-QTF-03 | Widget or QObject used from another thread, or a direct connection across threads (CWE-662) | Run it under the thread sanitizer | Queued connection |
| CPP-QTF-04 | QML, JavaScript or a plug-in loaded from the network or a writable folder (CWE-94) | Change the file | Built-in resources, and a signature check |
| CPP-QTF-05 | Text from outside shown as rich text in a widget or web view (CWE-79) | Send markup that loads a marker | setTextFormat(Qt::PlainText), and escape |
| CPP-QTF-06 | Object given to QML or a web channel offers more than the page needs (CWE-749) | Inspection. Read its invokable functions | A small object for the page |
| CPP-QTF-07 | qobject_cast, sender() or QPointer used without a check (CWE-476) | Delete the sender | Check it |

## Class libraries

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-LIB-01 | Library precondition broken (Boost, Eigen, OpenCV, POCO, ACE, protobuf) (CWE-628) | Run its debug checks | Follow its manual, and keep the checks on in tests |
| CPP-LIB-02 | Eigen or expression template kept with auto, or fixed size type not aligned (CWE-416) | Run under the address sanitizer | eval(), and aligned storage |
| CPP-LIB-03 | Library reports errors by its own hook that ends the process (CWE-248) | Inspection. Read its setup | Own hook that reaches the safe state |

## Embedded, firmware and RTOS

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-EMB-01 | Heap used while the device runs: new, containers, std::function, exceptions (CWE-1325) | Count allocations after start | Fixed storage, pmr on a fixed buffer, or allocate once at start |
| CPP-EMB-02 | Global constructors run before clocks, memory or the RTOS are ready, or never run (CWE-908) | Read the start code and the init list | Set up by a function call in a known order |
| CPP-EMB-03 | Local static with a guard in an interrupt or before the scheduler, or guards turned off (-fno-threadsafe-statics) (CWE-833) | Call it from two tasks | Set up before the tasks start |
| CPP-EMB-04 | Interrupt handler calls C++ code that allocates, locks, throws or blocks (CWE-662) | Inspection. Read the handler | Flag or queue only |
| CPP-EMB-05 | Register reached through a reference or bit field that is not volatile, or with several accesses where one is meant (CWE-758) | Inspection. Read the generated code | One volatile access; std::atomic is not for registers |
| CPP-EMB-06 | Waits for hardware without a time limit (CWE-835) | Stand-in that never answers | Limit, then an error |
| CPP-EMB-07 | Deep templates, recursion or large objects on a small task stack (CWE-121) | Measure the highest stack use | Static storage, or a larger stack with a reserve |
| CPP-EMB-08 | Debug port or read protection open, watchdog off (CWE-1191) | Inspection. Read the settings | Closed for production |
| CPP-EMB-09 | Update without a signature or against an old version (CWE-494) | Inspection. Offer a changed image to the function | Signature, and a counter for versions |
| CPP-EMB-10 | Pure virtual, terminate, new and assert handlers of the device are missing or loop forever (CWE-733) | Inspection. Read each handler | Each one brings the outputs to the safe state |
| CPP-EMB-11 | Virtual calls, exceptions or type information in a loop with a time limit, never measured (CWE-1322) | Measure the longest time on the target | Measured limit, or a simpler path |
| CPP-EMB-12 | C++ wrapper of an RTOS object copied, or destroyed while a task waits on it (CWE-664) | Inspection. Read the wrapper | No copies, and stop the users first |

## Functional safety and control behavior

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-SAF-01 | Exception, terminate or failed contract does not bring outputs to the safe state (CWE-636) | Cause it with stand-ins for the outputs | One handler that does it, tested |
| CPP-SAF-02 | Sensor value drives an output without a plausibility check (CWE-1284) | Lowest, highest, stuck and jumping value | Range, rate and age, then the safe state |
| CPP-SAF-03 | NaN, infinity or an empty optional reaches a limit or an output (CWE-754) | Pass each one | isfinite and has_value first; bad means fault |
| CPP-SAF-04 | Command to an output without an integrity check (CWE-353) | Change one bit | CRC against faults, and a MAC against people |
| CPP-SAF-05 | Old or bad quality value still used (CWE-672) | Stop the updates | Age and quality checked before use |
| CPP-SAF-06 | Units or scaling mixed on the way to an output (CWE-682) | One known case by hand | Unit types |
| CPP-SAF-07 | Watchdog fed from a timer, interrupt or by itself (CWE-754) | Inspection. Stop the main loop in a test | Fed only when each task has reported |
| CPP-SAF-08 | Interlock, limit or alarm can be bypassed in code (CWE-693) | Inspection. Who, how long, who is told | Permission, time limit, alarm and record |
| CPP-SAF-09 | Control loop drifts or misses its time, and nobody notices (CWE-691) | Slow work in the loop | Fixed next time, and report each miss |
| CPP-SAF-10 | Restart, reconnect or a new object sets outputs or limits to a default nobody asked for (CWE-665) | Restart in each state | Defined start state, and a person confirms |
| CPP-SAF-11 | Normal code can change data or timing of the safety part in the same program (CWE-693) | Inspection. Read memory and task borders | Separation by memory protection, partition or device |
| CPP-SAF-12 | Class with a safety task can be made, copied or used in a state that is not complete (CWE-665) | Inspection. Read its constructors | Only a complete object can exist |
| CPP-SAF-13 | Contract, assert or check is on in tests and off in the shipped build (CWE-1068) | Inspection. Compare both builds | Ship what was tested, and record the setting |

## Access to functions

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-ACC-01 | Function that changes the device can be reached without a login (CWE-306) | Send it without one | Check who and what, in one place |
| CPP-ACC-02 | Rights checked in the window or client only, not in the server or object (CWE-863) | Call the function directly | Check where the action happens |
| CPP-ACC-03 | No limit on login attempts (CWE-307) | Send many wrong ones | Limit and record |
| CPP-ACC-04 | Friend, public setter or debug interface goes around the check (CWE-862) | Inspection. Read who calls it | Private, with one checked way in |

## C++ in controllers, HMI, SCADA and robots

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-CTL-01 | C++ module in a PLC or motion runtime (TwinCAT, PLCnext, CODESYS, ctrlX) throws, allocates or blocks in its cycle (CWE-248) | Inspection. Read the cyclic function | Work in another task, and a fixed time |
| CPP-CTL-02 | Data shared with IEC 61131-3 tasks without the exchange of the platform; values from two cycles are mixed (CWE-362) | Inspection. Read the shared area | Ports or the copy function of the platform |
| CPP-CTL-03 | C++ struct and PLC data type differ in size, order or alignment (CWE-188) | Compare size and offsets of each field | static_assert on each, and one source for both |
| CPP-CTL-04 | Module built for another runtime version, or not signed as the platform asks (CWE-1104) | Inspection. Read the version and signature | Rebuild for each version, and sign |
| CPP-CTL-05 | Function block, method or service opened to the network by the platform without rights (CWE-749) | Inspection. Read what it publishes | Turn it off, or add rights |
| CPP-CTL-06 | Generated code (Simulink, SCADE, Qt, IDL) changed by hand, or not from the model that is approved (CWE-1068) | Inspection. Generate again and compare | Change the model |
| CPP-CTL-07 | ROS 2 or DDS node accepts commands from every participant (CWE-306) | Publish from another node | SROS 2 or DDS Security, and limits in the node |
| CPP-CTL-08 | Driver of an HMI, SCADA or gateway shows the last value as good after an error (CWE-754) | Cut the connection | Quality and time with each value |

## AI runtimes and GPU code

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-AIR-01 | Model file, shape or tensor size used without a check (inference engines, custom operators) (CWE-502) | Change the sizes in a copy of a model | Check sizes against the data before use |
| CPP-AIR-02 | Custom operator or GPU kernel writes past its tensor (CWE-787) | Smallest and odd shapes under the sanitizers | Check shapes at the start |
| CPP-AIR-03 | Host and GPU use the same memory without waiting (CUDA, SYCL, OpenCL) (CWE-362) | Run many times and compare | Wait or events, and one owner |
| CPP-AIR-04 | Result of a model goes to control without range, age and a fallback (CWE-754) | Feed noise and no input | Limits outside of the model, and a safe value |
| CPP-AIR-05 | Plug-in, delegate or provider loaded from a path that others can write (CWE-426) | Inspection. Read the path | Full path and signature |

## Kernel and drivers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-KRN-01 | Driver in C++: control code without rights or size checks (CWE-782) | Inspection. Read each code | Rights for each code, and buffered method |
| CPP-KRN-02 | Exception, global constructor or type information used in a kernel where they do not work (CWE-248) | Inspection. Read the build and the start code | Kernel subset of C++ |
| CPP-KRN-03 | User memory read twice, or a user pointer kept (CWE-367) | Inspection. Read the handler | Copy once |
| CPP-KRN-04 | Object with a destructor lives over a change of interrupt level or a held spin lock (CWE-662) | Inspection. Read its scope | Release in order, before the level changes |

## Boundaries with other languages

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-FFI-01 | extern "C" function trusts pointer, length or handle from Python, Java, .NET, Node or a PLC (CWE-20) | Call it with wrong sizes and an old handle | Check at the border |
| CPP-FFI-02 | Exception leaves a function called by another language (CWE-248) | Throw inside | Catch all, and return an error |
| CPP-FFI-03 | Reference count or lock of the other runtime wrong (pybind11, JNI, N-API) (CWE-911) | Call it from many threads and count | The holder types of the library |
| CPP-FFI-04 | Buffer of the other language kept after the call (CWE-416) | Release it there, then use it | Copy, or hold a reference |
| CPP-FFI-05 | std::string, vector or exception passed between modules built differently (CWE-762) | Build both ways and call | C types at the border |

## Mixed builds and binary interfaces

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-ABI-01 | Objects, libraries or plug-ins built with different compilers, standards, _GLIBCXX_USE_CXX11_ABI, runtime or iterator debug level (CWE-1103) | Inspection. Read the symbols and build notes | One toolchain and one set of options |
| CPP-ABI-02 | Option changes the layout of types and is not the same in all parts (packing, -fshort-enums, NDEBUG members) (CWE-758) | Inspection. Compare the builds | One place for such options |
| CPP-ABI-03 | Public class of a library changed: new member, virtual function or order, and old programs still load it (CWE-1103) | Inspection. Compare with an ABI tool | New version name, or pointer to implementation |
| CPP-ABI-04 | Program ships its own old C++ runtime (libstdc++, VC redistributable) (CWE-1395) | Inspection. Read its files | The supported runtime |

## Build, packages and compiled files

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-BLD-01 | Protections off: stack protector, /GS, FORTIFY, position independent, RELRO, DEP, ASLR (CWE-693) | Inspection. Read the build and the compiled file | The full set for the compiler |
| CPP-BLD-02 | Standard library checks off (_GLIBCXX_ASSERTIONS, _LIBCPP_HARDENING_MODE, _ITERATOR_DEBUG_LEVEL, _MSVC_STL_HARDENING) (CWE-693) | Inspection. Read the build | Fast mode in production, after a time test |
| CPP-BLD-03 | Control flow protection off (CFI, CET, /guard:cf, BTI and PAC), so a changed virtual table is followed (CWE-693) | Inspection. Read the compiled file | Turn on what the processor offers |
| CPP-BLD-04 | Warnings off: -Wall -Wextra -Wconversion -Wnon-virtual-dtor -Wold-style-cast, or /W4 (CWE-1127) | Inspection. Read the build | Turn on, and correct the code |
| CPP-BLD-05 | -ffast-math, /fp:fast, -fpermissive, /permissive or -fno-strict-aliasing without a reason (CWE-733) | Inspection. Read the build | Remove, or limit to one file |
| CPP-BLD-06 | Debug build, test sanitizer or debug iterators shipped (CWE-489) | Inspection. Read the compiled file | Release build |
| CPP-BLD-07 | CMake FetchContent, ExternalProject, Conan, vcpkg or submodule without a fixed version and hash (CWE-494) | Inspection. Read the files | Commit or version, and hash |
| CPP-BLD-08 | Third-party part with known weaknesses, or header-only library copied in without a version (CWE-1395) | Inspection. Look up the version | Update, or record the limit of the risk |
| CPP-BLD-09 | Custom build step, plug-in or toolchain file runs code from the project or a writable folder (CWE-427) | Inspection. Read the steps | Fixed tools with fixed paths |
| CPP-BLD-10 | Build cannot be repeated: no fixed compiler, options, standard or list of parts (SBOM) (CWE-1059) | Inspection. Build twice and compare | Record all of them |
| CPP-BLD-11 | C++20 module, header unit or precompiled header built with other options or old (CWE-758) | Inspection. Read the build graph | Build them with the same options |
| CPP-BLD-12 | Standard not set, so each compiler takes its own default (CWE-1127) | Inspection. Read the build | Set it, without extensions |

## Disclosure and debug code

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-DIS-01 | Type names, symbols, debug files or paths shipped (CWE-497) | Inspection. Read the compiled file | Strip, and keep symbols inside |
| CPP-DIS-02 | Secret or personal data in a log, trace or exception (CWE-532) | Inspection. Read the arguments | Leave it out |
| CPP-DIS-03 | Debug menu, test hook or hidden switch turns off a check (CWE-489) | Inspection. Read the condition | Not in production source |
| CPP-DIS-04 | Behavior changes on a date, counter or random value (CWE-511) | Inspection. Ask who put it there | Remove or document |
| CPP-DIS-05 | Memory dump or crash report sent or kept where others can read it (CWE-528) | Inspection. Read the settings | Protected folder, and ask before sending |

## Quality and maintainability

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-QLT-01 | Function has too many paths to test well (CWE-1121) | Inspection. Read the count | Split by task |
| CPP-QLT-02 | Class tree too deep, or one class does too much (CWE-1074) | Inspection. Read the numbers | Composition, and smaller classes |
| CPP-QLT-03 | Code that never runs, or a result that nobody uses (CWE-561) | Inspection. Search for the name | Remove, or add the missing call |
| CPP-QLT-04 | Public function, class or template without a test (CWE-1076) | Inspection. Read the coverage | Normal, limit and wrong input |
| CPP-QLT-05 | Note says that work or a fix is missing (CWE-546) | Inspection. Read the note | Finish, or put it on the POA&M |
| CPP-QLT-06 | Same code copied, and only one copy was corrected (CWE-1041) | Inspection. Compare them | One function |
| CPP-QLT-07 | Headers or modules depend on each other in a circle (CWE-1047) | Inspection. Read the includes | Split the interface |
| CPP-QLT-08 | switch over an enum or variant misses a value (CWE-478) | Add a value and build with -Wswitch-enum | Handle each one, and default for outside data |
| CPP-QLT-09 | Assignment in a condition, stray semicolon, missing braces or missing break (CWE-481) | Inspection. Read the line | Correct it, and turn on the warnings |
| CPP-QLT-10 | Two parameters of the same type can be swapped, and somewhere are (CWE-683) | Call with different values | Own types for each, or a struct with names |

## Embedded compilers and their projects

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-TCH-01 | Compiler of an embedded, RTOS or plant toolchain out of support, or its known defects never read (CWE-1104) | Inspection. Read the version | Supported version, or a list of defects that apply |
| CPP-TCH-02 | Embedded C++, Extended Embedded C++ or a partial library: features are missing or act differently (CWE-1127) | Inspection. Read the options | Know the list, and test on the target |
| CPP-TCH-03 | Message turned off in a project or pragma (CWE-1127) | Inspection. Read which one | Turn on, or give a reason |

## Legacy backlog: old versions, compilers and libraries

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-OLD-01 | std::auto_ptr: copying takes the object away. Removed in C++17 (CWE-477) | Inspection. Read each copy | std::unique_ptr |
| CPP-OLD-02 | Removed parts still used: random_shuffle, bind1st, mem_fun, unary_function, trigraphs, register, bool++ (CWE-477) | Inspection. Read the line | Their replacements |
| CPP-OLD-03 | Parts from before the 1998 standard: iostream.h, for-scope leak, implicit int, no namespace std (CWE-477) | Inspection. Build with a strict standard | Standard headers and scopes |
| CPP-OLD-04 | Deprecated or removed in C++20, C++23 or later: volatile compound operations, std::result_of, aligned_storage, codecvt, strstream (CWE-477) | Inspection. Build with the newer standard | The replacement in the note |
| CPP-OLD-05 | Same code means something else in a newer standard: u8 text, comparison rewriting, char8_t, noexcept in types, order of evaluation, range-for lifetime (CWE-733) | Build and test with both | Decide, and write the test |
| CPP-OLD-06 | Compiler without support: Visual C++ 6 to 2015, Borland, C++Builder, Watcom, Sun, aCC, MIPSpro, GCC, Clang (CWE-1104) | Inspection. Read the build or the compiled file | Supported one after a full test, or a recorded plan |
| CPP-OLD-07 | Library or class library without support: OWL, old MFC and ATL, VCL, RogueWave, STLport, ObjectSpace, CORBA ORBs, Motif wrappers, Qt 3 to 5 (CWE-1104) | Inspection. Read the version | Supported one, or limit its reach |
| CPP-OLD-08 | C++ library with known weaknesses (CWE-1395) | Inspection. Look up the version | Update, or record what limits it |
| CPP-OLD-09 | Built for a system without support: Windows CE, XP, 7, old Linux, old RTOS (CWE-1104) | Inspection. Read the build | Supported one, or protect it and plan its end |
| CPP-OLD-10 | time_t, CTime, COleDateTime or chrono stored in 32 bits; ends in 2038 (CWE-190) | Run with a date after 19 January 2038 | 64 bits in memory, files and messages |
| CPP-OLD-11 | Old casts, NULL, raw owning pointers and macros in code that is still changed (CWE-477) | Inspection. Read what changes | Modernize what you touch, with tests; not all at once |
| CPP-OLD-12 | Feature of a draft or technical specification used in a product (std::experimental, C++26 contracts and reflection) (CWE-1104) | Inspection. Read the build | Wait for the published standard, or record the compiler it is tied to |
| CPP-OLD-13 | Contract settings differ between files, or a check with a side effect is skipped (C++26 draft) (CWE-1068) | Build with each setting | One setting, and conditions without effect |

## Reported by a compiler, analyzer or sanitizer

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| CPP-ANA-01 | Defect reported by a compiler or analyzer (GCC, Clang, clang-tidy, MSVC, others by SARIF) (CWE-710) | Read it, then test it | Correct the code, not the message |
| CPP-ANA-02 | Memory error reported by a sanitizer, Valgrind or page heap in your own tests (CWE-119) | Run it again alone | As the matching check says |

## Memory (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-MEM-01 | gets() reads without any limit (CWE-242) | Send more bytes than the buffer holds | fgets with the buffer size, and handle a line that did not fit |
| C-MEM-02 | String copied into a fixed buffer without a limit (strcpy, stpcpy, wcscpy) (CWE-120) | Pass a string one byte longer than the buffer | Check the length first and refuse, or snprintf and check its result |
| C-MEM-03 | String appended without a limit (strcat, wcscat) (CWE-120) | Call with inputs whose total is longer than the buffer | Track the space left, and refuse what does not fit |
| C-MEM-04 | sprintf writes variable text without a limit (CWE-120) | Pass a value longer than the buffer | snprintf with the buffer size, and treat a cut result as an error |
| C-MEM-05 | scanf reads a string without a width (CWE-120) | Type a word longer than the buffer | Give a width one smaller than the buffer, or fgets and parse |
| C-MEM-06 | Copy length is not compared with the size of the destination (CWE-787) | Call with a length larger than the destination | Compare with the destination size before copying, and refuse |
| C-MEM-07 | strncat given the whole buffer size instead of the space left (CWE-193) | Fill the buffer, then append | sizeof buf - strlen(buf) - 1 |
| C-MEM-08 | strncpy result may have no terminator (CWE-170) | Pass a source exactly as long as the buffer | Set the last byte to zero, or use snprintf |
| C-MEM-09 | sizeof of a pointer used as the size of what it points to (CWE-467) | Check how many bytes are copied or cleared | sizeof *ptr times the count, or pass the size in |
| C-MEM-10 | Stack space sized by a variable (alloca or variable length array) (CWE-789) | Call with a very large and a negative size | A fixed maximum, or malloc with a checked size |
| C-MEM-12 | Memory used after it was freed (CWE-416) | Run the path under the address sanitizer | Set the pointer to NULL after free, and end the use before it |
| C-MEM-13 | Memory freed twice (CWE-415) | Run both frees under the address sanitizer | One owner and one free; set the pointer to NULL |
| C-MEM-14 | free() called on memory that was not allocated (CWE-590) | Run the path under the address sanitizer | Remove the free, or allocate the memory |
| C-MEM-15 | realloc result written over the only pointer; the memory is lost if it fails (CWE-401) | Make realloc fail and look for the leak | Keep the result in a second pointer and check it first |
| C-MEM-16 | Allocation result used without a check for NULL (CWE-690) | Make the allocation fail | Check for NULL and return an error |
| C-MEM-17 | Space for a string without room for the terminator (CWE-131) | Copy a string that fills it, under the address sanitizer | strlen(s) + 1 |
| C-MEM-18 | Allocation size multiplied without an overflow check (CWE-680) | Pass a count that makes the product wrap | calloc(count, size), or compare count with SIZE_MAX / size |
| C-MEM-19 | Allocated the size of a pointer, not of the object (CWE-131) | Fill the object under the address sanitizer | malloc(sizeof *ptr) |
| C-MEM-21 | Loop runs one element past the end of the array (CWE-193) | Run the loop under the address sanitizer | Use < with the number of elements |
| C-MEM-22 | memset arguments swapped: the length is zero (CWE-687) | Look at the memory after the call | memset(ptr, value, size) |
| C-MEM-24 | snprintf result used as a position or length; it can be larger than the buffer (CWE-787) | Pass text longer than the buffer | Compare the result with the buffer size first; negative means failure |
| C-MEM-25 | Terminator written one byte past the end after a full read (CWE-193) | Send exactly the buffer size | Read sizeof buf - 1 bytes |
| C-MEM-26 | Received bytes used as a string without a terminator (CWE-170) | Send a full buffer with no zero byte | Terminate after the received length, or use length based functions |
| C-MEM-27 | Pointer moved by a sizeof amount, so it is scaled twice (CWE-468) | Compare the address with the expected one | ptr + 1, or cast to a byte pointer first |
| C-MEM-28 | Copy limit is the size of the source, not of the destination (CWE-805) | Fill the source completely | Use the size of the destination |
| C-MEM-29 | Early return leaves allocated memory behind (CWE-401) | Take the error path under the leak checker | One exit that frees everything |
| C-MEM-30 | Fields read from a message before its length is checked (CWE-125) | Send a message shorter than the fields it should hold | Check the received length before the first read |
| C-MEM-31 | Sizes fixed in the source show that the write does not fit (CWE-787) | Run the call under the address sanitizer | Make the buffer large enough, or copy only what fits |
| C-MEM-33 | Pointer used where it is known to be NULL, or before it is checked for NULL (CWE-476) | Call with NULL | Check first, then use |
| C-MEM-34 | Allocated memory is never released in this function or handed on (CWE-401) | Run it many times under the leak checker | Free it on every path, or document who does |
| C-MEM-35 | Sizes fixed in the source show that the read goes past the end (CWE-126) | Run the call under the address sanitizer | Read only what the source holds |

## Integers (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-INT-01 | atoi or a similar function hides bad and out of range numbers (CWE-20) | Pass text, an empty string and a very large number | strtol with errno, end pointer and range checks |
| C-INT-05 | Unsigned value compared with less than zero; the check can never be true (CWE-570) | Inspection. Read the types | Compare before the subtraction or conversion |
| C-INT-06 | Countdown loop on an unsigned variable never ends (CWE-835) | Run it with a time limit | while (i-- > 0) |
| C-INT-08 | Character function called with plain char; negative values read outside its table (CWE-704) | Pass bytes above 127 | Cast to unsigned char |
| C-INT-09 | getchar or fgetc result kept in a char, so end of file and byte 255 look the same (CWE-197) | Read a file with byte 255 in it | Keep it in an int |

## Format strings (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-FMT-01 | Format string comes from a variable (CWE-134) | Pass %x and %s sequences in a test process | printf("%s", text) |
| C-FMT-02 | Log message comes from a variable and is used as a format (CWE-134) | Pass %x sequences | syslog(level, "%s", text) |
| C-FMT-03 | Number of values does not match the format string (CWE-685) | Inspection. Count them | Match them, and turn on -Wformat=2 |
| C-FMT-04 | %n writes to memory through a format string (CWE-134) | Inspection. Read the format | Use the return value of printf |

## Files (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-FIL-07 | chroot without chdir leaves a way out (CWE-243) | Inspection. Read the calls that follow | chdir("/") at once, then drop privileges |

## Privileges and environment (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-PRV-01 | Result of dropping privileges is ignored (CWE-273) | Make setuid fail and see that the program goes on | Check the result and stop |
| C-PRV-02 | User changed before the groups, so group rights stay (CWE-696) | Inspection. Read the order | setgroups, setgid, then setuid, each checked |
| C-PRV-03 | Environment variable trusted for a path, command or size (CWE-807) | Set the variable to a hostile value | secure_getenv, then check it like any input |
| C-PRV-05 | getlogin or cuserid used to decide who the user is (CWE-807) | Inspection. Read the line | getpwuid(geteuid()) |

## Cryptography (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-CRY-04 | Secret cleared with memset just before it goes out of use; the compiler may remove it (CWE-14) | Look for the call in the optimized code | explicit_bzero, memset_s or OPENSSL_cleanse |
| C-CRY-07 | Key too short (CWE-326) | Inspection. Read the size | RSA 3072 or more, or a current elliptic curve |

## Network (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-NET-05 | Obsolete address function (gethostbyname, inet_addr, inet_ntoa) (CWE-477) | Inspection. Read the call | getaddrinfo, inet_pton and inet_ntop |

## Signals, interrupts and locks (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-CON-02 | Signal handler changes a variable that is not volatile sig_atomic_t (CWE-364) | Inspection. Read the declaration | volatile sig_atomic_t, or a lock-free atomic |
| C-CON-03 | Return while a lock is still held (CWE-667) | Take that path, then try the lock with a time limit | One exit that unlocks |
| C-CON-04 | Function with hidden shared state used in threaded code (strtok, localtime and others) (CWE-663) | Two threads at the same time under the thread sanitizer | The _r version |
| C-CON-05 | Variable shared with an interrupt is not volatile or atomic (CWE-362) | Inspection. Read the declaration and both users | volatile for single reads, and a critical section for anything longer |
| C-CON-07 | RTOS call without FromISR inside an interrupt handler (CWE-662) | Inspection. Read the handler | The FromISR version, then portYIELD_FROM_ISR |
| C-CON-09 | Thread or lock call result ignored (CWE-252) | Inspection. Read the line | Check it and handle the failure |

## Error handling (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-ERR-02 | Result used as a pointer without a check for NULL (CWE-476) | Make the call fail | Check for NULL before use |
| C-ERR-04 | assert with a side effect; the work disappears in release builds (CWE-670) | Inspection. Read the line | Do the work first, then assert the result |
| C-ERR-06 | strtol result used without checking errno or the end pointer (CWE-252) | Pass text and a very large number | Set errno to 0, check it, and check the end pointer |
| C-ERR-07 | Result compared with a value the call never returns, so a failure is not seen (CWE-253) | Make the call fail | Compare with the value the manual gives for failure |

## Logic (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-LOG-07 | & or \\| mixed with a comparison without brackets (CWE-783) | Inspection. Read the precedence | if ((flags & MASK) == VALUE) |
| C-LOG-08 | Strings compared with == compare addresses (CWE-597) | Inspection. Read the line | strcmp |
| C-LOG-09 | Macro arguments or result without brackets (CWE-783) | Inspection. Expand it with a + b | Brackets around each argument and the whole result |
| C-LOG-10 | Code after return, break or goto can never run (CWE-561) | Inspection. Read the block | Remove it, or fix the condition |
| C-LOG-11 | ! applies to one side only, not to the whole comparison (CWE-480) | Inspection. Read the precedence | if (!(a & b)), or a != b |
| C-LOG-12 | Macro with several statements breaks under if (CWE-670) | Inspection. Expand it under an if without braces | do { ... } while (0) |

## Resources (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-RES-01 | File, socket or handle opened and never closed in this function (CWE-775) | Count open files over many calls | Close it on every path |
| C-RES-02 | Function calls itself with no limit on depth (CWE-674) | Input nested far deeper than normal | A depth limit, or a loop |

## Undefined behavior (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-UND-02 | String literal changed through a pointer (CWE-758) | Run the path | A char array |
| C-UND-03 | Overflow check that relies on overflow; the compiler may remove it (CWE-758) | Inspection. Look at the optimized code | Compare before the arithmetic |

## Embedded and RTOS (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-EMB-06 | RTOS stack overflow check or assert turned off (CWE-121) | Inspection. Read the configuration | configCHECK_FOR_STACK_OVERFLOW 2, and an assert that reaches a safe state |

## Kernel (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-KRN-01 | Result of copy_from_user or copy_to_user ignored (CWE-252) | Pass a bad address in a test machine | Return -EFAULT |
| C-KRN-04 | Structure copied to user space without clearing it first (CWE-908) | Look for old bytes in the padding | memset first, or zero the allocation |

## Boundaries with other languages (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-FFI-02 | Result from the other language's runtime used without a check (CWE-476) | Make the call fail | Check for NULL or a pending exception |

## Disclosure (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-DIS-01 | Memory address or internal detail printed or logged (CWE-497) | Inspection. Read the format | Leave it out |

## Compiled files (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-BLD-07 | Library search path is relative or writable by others (CWE-426) | Inspection. Read the RPATH or RUNPATH | Remove it, or use a full protected path |
| C-BLD-08 | Compiled file calls functions that cannot be used safely (CWE-477) | Inspection. Read its imports | Rebuild from source with safe calls |

## Control behavior (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-SAF-08 | Lock without priority inheritance in code that uses priorities (CWE-667) | Hold the lock in a low priority task while a high priority task waits | A mutex with priority inheritance, not a binary semaphore |

## Quality (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-QLT-02 | Blocks nested more than five deep (CWE-1124) | Inspection. Read the line | Return early, or move inner blocks to functions |
| C-QLT-04 | Result is stored but never used (CWE-563) | Inspection. Read what should happen with it | Use it, or remove it |

## Windows (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-WIN-01 | CreateProcess without a program name, so a path with a space can start another program (CWE-428) | Put a marker program at the first part of the path on a test machine | Pass the full path as the first argument, and quote the command line |
| C-WIN-02 | Program or document opened from variable text (ShellExecute, WinExec) (CWE-78) | Pass a name that starts a harmless marker program | A fixed program with checked arguments |
| C-WIN-05 | Result of an impersonation call ignored, so work continues with the service's rights (CWE-273) | Make the call fail and see which account does the work | Stop when it fails, and check RevertToSelf too |
| C-WIN-06 | Registry text used without making sure it ends (CWE-170) | Store a value with no terminator | RegGetValue with RRF_RT_REG_SZ, or add the terminator |
| C-WIN-07 | CreateFile result compared with NULL, but failure is INVALID_HANDLE_VALUE (CWE-253) | Open a file that does not exist | Compare with INVALID_HANDLE_VALUE |
| C-WIN-08 | Memory that can be written and run at the same time (CWE-693) | Inspection. Read the flags | Write first, then change it to read and run only |
| C-WIN-09 | Old Windows cryptography interface (CWE-477) | Inspection. Read the call | The CNG functions, such as BCryptGenRandom |
| C-WIN-10 | Handle asks for every right (CWE-250) | Inspection. Read what the handle is used for | Ask only for the rights that are used |
| C-WIN-13 | Child program inherits every open handle (CWE-403) | List the handles in the child | FALSE, or a list of the handles it needs |
| C-WIN-14 | Obsolete Windows function that hides errors or has no limit (CWE-477) | Inspection. Read the call | The replacement in the note |

## macOS and iOS (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-MAC-01 | AuthorizationExecuteWithPrivileges runs a program as root without checking it (CWE-250) | Inspection. Read the call | A signed helper installed with SMAppService |
| C-MAC-02 | Certificate check in Secure Transport or Security framework turned off or ignored (CWE-295) | Connect to a local server with a wrong certificate | Use SecTrustEvaluateWithError and stop when it fails |
| C-MAC-04 | Result of SecRandomCopyBytes ignored (CWE-252) | Make it fail and look at the key | Stop when it is not errSecSuccess |
| C-MAC-05 | CFStringGetCStringPtr can return NULL and is used at once (CWE-476) | Pass text with characters outside ASCII | Fall back to CFStringGetCString and check it |
| C-MAC-06 | Deprecated Apple function (CWE-477) | Inspection. Read the call | The replacement in the note |
| C-MAC-07 | Entitlement removes a protection of macOS (CWE-693) | Inspection. Read the file | Remove it, or record why it is needed |
| C-MAC-08 | Keychain item readable while the device is locked (CWE-522) | Inspection. Read the attribute | kSecAttrAccessibleWhenUnlockedThisDeviceOnly, or after first unlock if it must run in the background |

## Old functions (from the C skill)

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-OLD-02 | Obsolete function (bcopy, bzero, index, ftime, usleep and others) (CWE-477) | Inspection. Read the call | The current standard function |
