# Facts from a server

A person runs a read-only query file from `../assets/server-facts` and hands over the text. For another database, write the same lines by hand or with a query of your own. One fact stands on one line:

```
topic|name|value|extra
```

`extra` holds pairs such as `last=2026-05-04;program=Historian`. Leave out what you do not know.

| Topic | Name | Value | Extra |
|---|---|---|---|
| `server` | `engine` or `version` | SQL Server, 15.0.4390 | |
| `edition` | Express Edition | | |
| `setting` | Name of the setting | Its value | |
| `account` | Name of the account | `admin` or `normal` | `disabled=1`, `last=` day of the last login or `never`, `created=` day, `program=` who uses it, `password=empty` or `default`, `hash=` kind of the hash and never the hash, `lock=0` when wrong passwords have no limit |
| `database` | Name | | |
| `level` | Database | Compatibility level | |
| `object` | schema.name | TABLE, VIEW, PROCEDURE ... | |
| `index` | table.index | How often it was read | `writes=` how often it was written |
| `size` | Database | Megabytes | `limit_mb=` limit of the edition |
| `link` | Name of the link | Other server | `user=` account there |
| `session` | Name of the program | Address | `user=` account |
| `trigger` | table.trigger | `on` or `disabled` | |
| `rule` | table.rule | `ok`, `disabled`, `not trusted` or `not valid` | |
| `job` | Name | Owner | `notify=0` when nobody is told |
| `backup` | Database | Day of the last backup, or `never` | `encrypted=0` |

Never write a password, a hash or a row of a table into it. The tool refuses text that looks like one. Keep the file private: it shows an attacker where to begin.

## What only a person knows

Copy `../assets/answers-template.json`:

| Key | Question |
|---|---|
| `restore_test` | When was a backup restored and compared, and by whom? |
| `interfaces` | A list of all programs, reports, people and devices that read or write this database |
| `owner` | Who decides about it? |
| `zone` | In which zone does it stand, and who reaches it from another one? |
| `safety` | Does a protection, trip or interlock depend on it? |
| `backup_place` | Where do the backups lie, and who can delete them? |
| `who_changes` | Who may change procedures, and how is it recorded? |
| `maker_allows` | Which versions does the maker of the system allow? |
