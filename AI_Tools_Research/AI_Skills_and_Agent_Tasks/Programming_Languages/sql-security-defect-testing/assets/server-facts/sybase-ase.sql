-- Facts about a Sybase ASE server, from 12.5 on. It only reads the system tables: no rows of your tables, no passwords.
-- A person runs it:  isql -S SERVER -U NAME -D DATABASE -b -i sybase-ase.sql -o facts.txt
set nocount on
go
select 'server|engine|Sybase ASE|'
select 'server|version|' + convert(varchar(20), @@version_as_integer / 1000) + '.' + convert(varchar(20), (@@version_as_integer % 1000) / 100) + '|'
go
select 'account|' + name + '|' + case when exists (select 1 from master..sysloginroles r where r.suid = l.suid and r.srid = 0) then 'admin' else 'normal' end + '|' + case when status & 2 = 2 then 'disabled=1;' else '' end + case when lastlogindate is null then '' else 'last=' + str_replace(convert(varchar(10), lastlogindate, 111), '/', '-') end from master..syslogins l
select 'object|' + user_name(uid) + '.' + name + '|' + type + '|' from sysobjects where type in ('U', 'V', 'P', 'TR')
select 'setting|' + lower(comment) + '|' + convert(varchar(20), value) + '|' from master..sysconfigures where comment in ('xp_cmdshell context', 'enable cis', 'allow updates to system tables')
select distinct 'session|' + isnull(program_name, 'unnamed') + '|' + isnull(ipaddr, '') + '|user=' + suser_name(suid) from master..sysprocesses where suid > 0 and spid <> @@spid
go
