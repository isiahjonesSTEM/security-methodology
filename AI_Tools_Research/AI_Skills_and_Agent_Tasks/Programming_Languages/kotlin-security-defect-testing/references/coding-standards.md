# Checks and other analyzers

Which rule of detekt, of Android lint or of the Kotlin compiler covers the same topic as each check. Use it to plan a review, to turn on the matching rule in a build, or to explain a finding to a team that works with them.

It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule, and the rule finds cases that the check does not.

| Check | Defect | Nearest rule |
|---|---|---|
| KT-NUL-01 | !! on a value that can be null: from a map, a search, a stored setting or another device; the app ends there | detekt UnsafeCallOnNullableType, MapGetWithNotNullAssertionOperator |
| KT-NUL-02 | Result of a Java function that can be null is used as if it were always there; Kotlin cannot see it | detekt HasPlatformType |
| KT-NUL-04 | lateinit value is read on a way on which nobody has set it | detekt LateinitUsage |
| KT-NUL-05 | Cast with as to a type without ? of a value that can be null or another type; it throws | detekt UnsafeCast, NullableToStringCall |
| KT-NUL-08 | Text of a value that can be null is shown or stored with toString() or a template; it becomes the word null | detekt NullableToStringCall |
| KT-NUL-09 | Two reads of a changeable field: checked in the first, used in the second with !!; another thread sets it to null in between | detekt NullCheckOnMutableProperty |
| KT-NUL-11 | Property of a class is used by init or by another property above the line where it gets its value; it is still null or 0 | detekt PropertyUsedBeforeDeclaration |
| KT-EXC-01 | Exception is caught and nothing is done | detekt EmptyCatchBlock, SwallowedException |
| KT-EXC-03 | Throwable or Error is caught, also lack of memory and defects of the program | detekt TooGenericExceptionCaught |
| KT-EXC-04 | Exception, runCatching or catch takes the CancellationException of a coroutine; it goes on although it was told to stop | detekt SuspendFunSwallowedCancellation |
| KT-EXC-05 | Result of runCatching or of a function with Result is not looked at; the failure is gone | detekt IgnoredReturnValue, compiler RETURN_VALUE_NOT_USED |
| KT-EXC-07 | New exception without the first one as its cause | detekt ThrowingExceptionsWithoutMessageOrCause |
| KT-EXC-08 | return or throw in finally hides the exception and the result | detekt ReturnFromFinally, ThrowingExceptionFromFinally |
| KT-EXC-11 | TODO(), error() or a not-null check in a way that can be reached in service; it ends the app | detekt NotImplementedDeclaration |
| KT-EXC-12 | exitProcess, System.exit, killProcess or halt in a library, service or screen; nothing is put into a safe state | detekt ExitOutsideMain |
| KT-EXC-15 | Result of a call that says whether it worked is not looked at: delete, mkdirs, commit, tryLock, offer, waitFor | compiler RETURN_VALUE_NOT_USED, lint CheckResult |
| KT-NUM-17 | Comparison that is always true or always false for these types or values | compiler SENSELESS_COMPARISON |
| KT-NUM-19 | Numbers compared with ===; it asks for the same object and fails above 127 | compiler DEPRECATED_IDENTITY_EQUALS |
| KT-STR-04 | Text is changed or formatted with the language of the device: String.format, or lowercase of Java; numbers get a comma and an i changes | lint DefaultLocale, detekt ImplicitDefaultLocale |
| KT-STR-12 | Format and values do not fit: too few values, or another kind | lint StringFormatInvalid |
| KT-STR-15 | Result of a function that gives a new text, list or date is thrown away; the old one does not change | detekt IgnoredReturnValue, compiler RETURN_VALUE_NOT_USED |
| KT-TIM-04 | Date pattern with YYYY, hh, mm or DD in the wrong place | lint WeekBasedYear, SimpleDateFormat |
| KT-TIM-07 | Date pattern or number format without a language; the text changes with the settings of the device | lint SimpleDateFormat |
| KT-COL-04 | Range that counts down with ..; the loop never runs | detekt InvalidRange |
| KT-COL-06 | Changeable list of the class is handed out as List; the caller sees changes, and can cast and change it | detekt DoubleMutabilityForCollection |
| KT-COL-07 | map, filter, sorted, plus or another function that gives a new list is called without using the result | detekt IgnoredReturnValue, compiler RETURN_VALUE_NOT_USED |
| KT-COL-13 | Arrays compared with ==, or used as a key or in a data class; it asks for the same object | compiler ARRAY_EQUALITY_OPERATOR_CAN_BE_REPLACED_WITH_CONTENT_EQUALS |
| KT-CLS-01 | equals without hashCode, or the other way round | detekt EqualsWithHashCodeExist |
| KT-CLS-02 | Data class with a property outside of its brackets; equals, hashCode, copy and toString ignore it | detekt DataClassContainsFunctions |
| KT-CLS-03 | Data class with var or a changeable list; copy shares it, and a key in a map gets lost | detekt DataClassShouldBeImmutable |
| KT-CLS-10 | Values compared with === where the content was meant | detekt AvoidReferentialEquality |
| KT-CTL-01 | when over a value from outside without else, or with an else that does nothing; an unknown state passes without a word | compiler NO_ELSE_IN_WHEN |
| KT-CTL-02 | else in a when over a sealed class or an enum of the project; a new state is taken for an old one, and the compiler cannot warn | detekt ElseCaseInsteadOfExhaustiveWhen |
| KT-CTL-03 | Lambda is written but never called: { ... } as a statement, or = { ... } where { ... } was meant | compiler UNUSED_LAMBDA_EXPRESSION |
| KT-CTL-04 | return inside of forEach, let or another { ... } leaves the whole function, or only one round, against the meaning | detekt LabeledExpression |
| KT-CTL-06 | The same condition twice, or two branches that do the same | compiler DUPLICATE_BRANCH_CONDITION_IN_WHEN |
| KT-CTL-09 | this, it or a name means another object than expected: apply inside of apply, or it inside of it | detekt NestedScopeFunctions |
| KT-CTL-11 | Code behind return, throw or a call that never comes back | detekt UnreachableCode, compiler UNREACHABLE_CODE |
| KT-COR-02 | GlobalScope, or an own CoroutineScope that nobody cancels; the work goes on after the screen or service is gone | detekt GlobalCoroutineUsage |
| KT-COR-03 | Call that blocks, such as a file, socket, database, sleep or lock, in a coroutine on Main or Default | detekt SleepInsteadOfDelay, InjectDispatcher |
| KT-COR-14 | Screen is changed from a thread that is not the main thread | lint WrongThread |
| KT-COR-17 | Lock of Java or synchronized is held across a point that waits (suspend); another thread goes on without it | compiler SUSPENSION_POINT_INSIDE_CRITICAL_SECTION |
| KT-RES-01 | File, stream, socket or cursor is not closed on every way out | lint Recycle |
| KT-JVA-04 | Unchecked cast to a type with &lt; >, such as as List&lt;Setpoint>; it fails later in another place | compiler UNCHECKED_CAST |
| KT-JVA-05 | List from Java is taken as read-only, although Java can change it, or the other way round | detekt DontDowncastCollectionTypes |
| KT-NAT-04 | Native library is loaded by a path or name from outside | lint UnsafeDynamicallyLoadedCode |
| KT-AND-01 | Screen, service, receiver or provider is open to all apps on the device (exported) without a permission | lint ExportedService, ExportedReceiver, ExportedContentProvider |
| KT-AND-03 | Intent inside of an Intent is started or its result is given back; another app reaches closed parts | lint UnsafeIntentLaunch |
| KT-AND-04 | PendingIntent that others can change: FLAG_MUTABLE, no flag, or an Intent without a target | lint UnspecifiedImmutableFlag, MutableImplicitPendingIntent |
| KT-AND-05 | Message to all apps (sendBroadcast, sticky, or an Intent without a package) with data or a command | lint UnsafeImplicitIntentLaunch |
| KT-AND-06 | Receiver is registered at run time without RECEIVER_NOT_EXPORTED or a permission | lint UnspecifiedRegisterReceiverFlag |
| KT-AND-08 | Result of a permission request is not checked, or the call is made without asking; it throws or does nothing | lint MissingPermission |
| KT-AND-12 | debuggable, testOnly or a debug screen in the version for the plant | lint HardcodedDebugMode |
| KT-AND-13 | minSdk or targetSdk so old that protections of Android are missing | lint ExpiredTargetSdkVersion, OldTargetApi |
| KT-UIS-01 | Screen, view or Context of a screen is kept in a companion, object, ViewModel or long work; it is never freed | lint StaticFieldLeak |
| KT-WVW-02 | Program is open to the page: addJavascriptInterface with pages that are not all your own | lint JavascriptInterface, AddJavascriptInterface |
| KT-WVW-03 | JavaScript is on for pages that do not need it or come from outside | lint SetJavaScriptEnabled |
| KT-WVW-05 | onReceivedSslError goes on with proceed() | lint WebViewClientOnReceivedSslError |
| KT-WVW-07 | Link from outside (deep link) opens a screen or does something without login or a check | lint AppLinkUrlError |
| KT-STO-02 | File is stored where other apps can read or change it: external storage, MODE_WORLD_READABLE, Downloads | lint WorldReadableFiles, SetWorldReadable |
| KT-STO-03 | Backup or transfer to a new device takes secrets and device keys with it | lint AllowBackup, DataExtractionRules |
| KT-STO-07 | Settings are written with apply, and the app ends right after it; or read and written in steps | lint ApplySharedPref, CommitPrefEdits |
| KT-BGW-02 | Alarm reaches the person only through a notification that can be off, late or silent | lint NotificationPermission |
| KT-BGW-08 | Service is started from the background, or without a type for a foreground service; newer Android ends the app | lint ForegroundServiceType |
| KT-NET-01 | Data or logins go over the network without encryption: http, ws, tcp, ftp | lint UsesCleartextTraffic |
| KT-TLS-01 | Certificate is not checked: an own TrustManager that accepts all | lint TrustAllX509TrustManager, CustomX509TrustManager |
| KT-TLS-02 | Name in the certificate is not checked: HostnameVerifier that gives true | lint BadHostnameVerifier, AllowAllHostnameVerifier |
| KT-TLS-04 | Network settings of the app trust certificates that the user adds, or an old test authority | lint AcceptsUserCertificates |
| KT-TLS-06 | Socket of SSLSocketFactory without a check of the name | lint SSLCertificateSocketFactoryGetInsecure |
| KT-CRY-02 | Cipher without a mode or with ECB; the same parts look the same | lint GetInstance |
| KT-CRY-05 | Random, Math.random or a seed for a token, key or password | lint SecureRandom, TrulyRandom |
| KT-LOG-03 | Log.d, println or printStackTrace in the version for the plant | lint LogConditional, detekt PrintStackTrace |
| KT-PKG-03 | Library without a fixed version: +, latest.release, a range, or SNAPSHOT | lint GradleDynamicVersion |
| KT-PKG-04 | Repository without encryption, open to everybody, or in an order in which a foreign package wins | lint JcenterRepositoryObsolete |
| KT-APK-05 | Native library without protection, with a known weakness, or not for 16 KB pages | lint Aligned16KB |
| KT-OLD-03 | Language feature or function that is gone or changes in a newer version of Kotlin | compiler DEPRECATION |
| KT-OLD-06 | Old Android function: AsyncTask, startActivityForResult, IntentService, onBackPressed, Handler() | lint Deprecated |
| KT-QLT-01 | Function is too long, too deep or has too many ways to be tested | detekt LongMethod, CyclomaticComplexMethod |
| KT-QLT-02 | Code that nobody calls, or that is switched off as a comment | detekt UnusedPrivateMember |
| KT-QLT-04 | TODO, FIXME or HACK in code that commands, checks or protects | detekt ForbiddenComment |
| KT-QLT-06 | Number without a name or unit decides about time, limits or addresses | detekt MagicNumber |
| KT-QLT-10 | Several devices, screens or tasks in one object that all can change | detekt LargeClass, TooManyFunctions |

82 of 436 checks have a close match. The others are about plants, protocols, settings, compiled files or age, or about mistakes that we know no rule of these tools for: KT-NUL-03, KT-NUL-06, KT-NUL-07, KT-NUL-10, KT-NUL-12, KT-EXC-02, KT-EXC-06, KT-EXC-09, KT-EXC-10, KT-EXC-13, KT-EXC-14, KT-EXC-16, KT-EXC-17, KT-EXC-18, KT-NUM-01, KT-NUM-02, KT-NUM-03, KT-NUM-04, KT-NUM-05, KT-NUM-06, KT-NUM-07, KT-NUM-08, KT-NUM-09, KT-NUM-10, KT-NUM-11, KT-NUM-12, KT-NUM-13, KT-NUM-14, KT-NUM-15, KT-NUM-16, KT-NUM-18, KT-STR-01, KT-STR-02, KT-STR-03, KT-STR-05, KT-STR-06, KT-STR-07, KT-STR-08, KT-STR-09, KT-STR-10, KT-STR-11, KT-STR-13, KT-STR-14, KT-STR-16, KT-STR-17, KT-TIM-01, KT-TIM-02, KT-TIM-03, KT-TIM-05, KT-TIM-06, KT-TIM-08, KT-TIM-09, KT-COL-01, KT-COL-02, KT-COL-03, KT-COL-05, KT-COL-08, KT-COL-09, KT-COL-10, KT-COL-11, KT-COL-12, KT-COL-14, KT-COL-15, KT-COL-16, KT-CLS-04, KT-CLS-05, KT-CLS-06, KT-CLS-07, KT-CLS-08, KT-CLS-09, KT-CLS-11, KT-CLS-12, KT-CTL-05, KT-CTL-07, KT-CTL-08, KT-CTL-10, KT-CTL-12, KT-CTL-13, KT-JSN-01, KT-JSN-02, KT-JSN-03, KT-JSN-04, KT-JSN-05, KT-JSN-06, KT-JSN-07, KT-JSN-08, KT-JSN-09, KT-JSN-10, KT-JSN-11, KT-JSN-12, KT-JSN-13, KT-COR-01, KT-COR-04, KT-COR-05, KT-COR-06, KT-COR-07, KT-COR-08, KT-COR-09, KT-COR-10, KT-COR-11, KT-COR-12, KT-COR-13, KT-COR-15, KT-COR-16, KT-COR-18, KT-COR-19, KT-COR-20, KT-FLW-01, KT-FLW-02, KT-FLW-03, KT-FLW-04, KT-FLW-05, KT-FLW-06, KT-FLW-07, KT-FLW-08, KT-FLW-09, KT-FLW-10, KT-FLW-11, KT-FLW-12, KT-THR-01, KT-THR-02, KT-THR-03, KT-THR-04, KT-THR-05, KT-THR-06, KT-THR-07, KT-THR-08, KT-THR-09, KT-THR-10, KT-THR-11, KT-THR-12, KT-THR-13, KT-THR-14, KT-RES-02, KT-RES-03, KT-RES-04, KT-RES-05, KT-RES-06, KT-RES-07, KT-RES-08, KT-RES-09, KT-RES-10, KT-JVA-01, KT-JVA-02, KT-JVA-03, KT-JVA-06, KT-JVA-07, KT-JVA-08, KT-NAT-01, KT-NAT-02, KT-NAT-03, KT-NAT-05, KT-NAT-06, KT-NAT-07, KT-NAT-08, KT-NAT-09, KT-NAT-10, KT-AND-02, KT-AND-07, KT-AND-09, KT-AND-10, KT-AND-11, KT-AND-14, KT-AND-15, KT-AND-16, KT-UIS-02, KT-UIS-03, KT-UIS-04, KT-UIS-05, KT-UIS-06, KT-UIS-07, KT-UIS-08, KT-UIS-09, KT-UIS-10, KT-UIS-11, KT-UIS-12, KT-UIS-13, KT-WVW-01, KT-WVW-04, KT-WVW-06, KT-WVW-08, KT-WVW-09, KT-STO-01, KT-STO-04, KT-STO-05, KT-STO-06, KT-STO-08, KT-STO-09, KT-STO-10, KT-BLE-01, KT-BLE-02, KT-BLE-03, KT-BLE-04, KT-BLE-05, KT-BLE-06, KT-BLE-07, KT-BLE-08, KT-BLE-09, KT-BLE-10, KT-BGW-01, KT-BGW-03, KT-BGW-04, KT-BGW-05, KT-BGW-06, KT-BGW-07, KT-BGW-09, KT-FIL-01, KT-FIL-02, KT-FIL-03, KT-FIL-04, KT-FIL-05, KT-FIL-06, KT-FIL-07, KT-FIL-08, KT-CMD-01, KT-CMD-02, KT-CMD-03, KT-CMD-04, KT-CMD-05, KT-SQL-01, KT-SQL-02, KT-SQL-03, KT-SQL-04, KT-SQL-05, KT-SQL-06, KT-SQL-07, KT-SQL-08, KT-SQL-09, KT-INJ-01, KT-INJ-02, KT-INJ-03, KT-INJ-04, KT-INJ-05, KT-INJ-06, KT-WEB-01, KT-WEB-02, KT-WEB-03, KT-WEB-04, KT-WEB-05, KT-WEB-06, KT-WEB-07, KT-WEB-08, KT-WEB-09, KT-WEB-10, KT-WEB-11, KT-WEB-12, KT-WEB-13, KT-WEB-14, KT-ACC-01, KT-ACC-02, KT-ACC-03, KT-ACC-04, KT-ACC-05, KT-ACC-06, KT-ACC-07, KT-ACC-08, KT-ACC-09, KT-NET-02, KT-NET-03, KT-NET-04, KT-NET-05, KT-NET-06, KT-NET-07, KT-NET-08, KT-TLS-03, KT-TLS-05, KT-TLS-07, KT-CRY-01, KT-CRY-03, KT-CRY-04, KT-CRY-06, KT-CRY-07, KT-CRY-08, KT-CRY-09, KT-SEC-01, KT-SEC-02, KT-SEC-03, KT-SEC-04, KT-SEC-05, KT-SEC-06, KT-SEC-07, KT-LOG-01, KT-LOG-02, KT-LOG-04, KT-LOG-05, KT-SCD-01, KT-SCD-02, KT-SCD-03, KT-SCD-04, KT-SCD-05, KT-SCD-06, KT-SCD-07, KT-SCD-08, KT-SCD-09, KT-SCD-10, KT-SCD-11, KT-PRT-01, KT-PRT-02, KT-PRT-03, KT-PRT-04, KT-PRT-05, KT-PRT-06, KT-PRT-07, KT-PRT-08, KT-PRT-09, KT-PRT-10, KT-PRT-11, KT-SAF-01, KT-SAF-02, KT-SAF-03, KT-SAF-04, KT-SAF-05, KT-SAF-06, KT-SAF-07, KT-SAF-08, KT-SAF-09, KT-SAF-10, KT-SAF-11, KT-PKG-01, KT-PKG-02, KT-PKG-05, KT-PKG-06, KT-PKG-07, KT-PKG-08, KT-BLD-01, KT-BLD-02, KT-BLD-03, KT-BLD-04, KT-BLD-05, KT-BLD-06, KT-BLD-07, KT-APK-01, KT-APK-02, KT-APK-03, KT-APK-04, KT-APK-06, KT-OLD-01, KT-OLD-02, KT-OLD-04, KT-OLD-05, KT-OLD-07, KT-OLD-08, KT-OLD-09, KT-RUN-01, KT-RUN-02, KT-RUN-03, KT-RUN-04, KT-RUN-05, KT-QLT-03, KT-QLT-05, KT-QLT-07, KT-QLT-08, KT-QLT-09, KT-ANA-01.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.
