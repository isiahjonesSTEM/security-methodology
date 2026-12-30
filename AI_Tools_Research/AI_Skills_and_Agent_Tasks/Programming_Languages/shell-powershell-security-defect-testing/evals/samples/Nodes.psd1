# Sample with planted defects, one label for each. It is read by the tests and is never run.
@{
    AllNodes = @(
        @{
            NodeName = 'hmi1'
            PSDscAllowPlainTextPassword = $true               # EXPECT SH-PSR-14
        }
    )
}
