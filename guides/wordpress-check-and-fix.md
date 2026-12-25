# Check and fix a WordPress site you fear is compromised

This guide is for owners and administrators of WordPress sites who think an attacker may have been on the server or in the admin area. It is general advice. It does not describe any single incident, and it does not name any weakness in any product.

Licence: CC BY 4.0, see `LICENSE.md`.

Related campaigns: CW-C-0001, CW-C-0003, CW-C-0005, CW-C-0011, CW-C-0014, CW-C-0018. Each step carries a MITRE ATT&CK technique id in brackets, so you can map your findings to a report.

## Read this first
- This guide cannot tell you that a site is safe or clean. Finding nothing only means that the checks below found nothing. Write down what you checked and when.
- Take a full copy of the files and the database before you change anything, and keep it offline. It is evidence, and your host or insurer may ask for it.
- Close the way in first, then remove what the attacker left. If you remove files first, the attacker can come back through the same door.
- If the site takes payments, tell your payment provider early.
- If you find a flaw in a product, report it to the vendor before you tell anyone else. See `CONTRIBUTING.md`, section "Responsible disclosure".

## 1. Users and passwords
1. [T1078] Open Users in the admin area and list every account with the Administrator role. Compare the list with the people you know. Check the role of every other account as well. Attackers create accounts and give them a normal-looking name.
2. [T1136] Look at the registration date of each account. Any account created on a day that nobody on your team created one needs an explanation. If you have shell access, `wp user list --fields=ID,user_login,user_email,roles,user_registered` shows the same data.
3. [T1098] Check whether an existing account has a changed email address or an unexpected role. Check application passwords on each account (profile page, section Application Passwords) and revoke any you do not recognise. [T1550.001]
4. Check the database directly, because an account can be hidden from the admin screen by code. Compare the count of rows in the users table with the count shown in the admin area. A difference is a finding. [T1564]
5. [T1110] After you close the way in (section 9), reset the password of every account and force a new login for all sessions. Turn on two-step login for every administrator.

## 2. Must-use plugins and drop-in files
1. [T1505.003] List `wp-content/mu-plugins/`. Must-use plugins load on every request, they do not appear in the normal plugin list in the same way, and they cannot be turned off from the admin area. Most sites have none. Read every file you find.
2. [T1546] Check the drop-in files in `wp-content/`: `advanced-cache.php`, `object-cache.php`, `db.php`, `maintenance.php`, `sunrise.php`. If you do not use a caching or database plugin that needs one, the file should not exist.
3. Read `wp-config.php` for lines you did not add, especially code that runs before WordPress loads, and check `.htaccess`, `.user.ini` and `php.ini` in the web root and in `wp-content/` for `auto_prepend_file` or `auto_append_file`. [T1554]

## 3. PHP where PHP does not belong
1. [T1505.003] List PHP files in the uploads folder. A normal site keeps images and documents there and no PHP.

   ```
   find wp-content/uploads -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.php[0-9]' -o -iname '*.inc' \)
   ```

2. [T1036.005] Search files that are named like images or documents for the PHP opening tag:

   ```
   grep -rIl --include='*.jpg' --include='*.jpeg' --include='*.png' --include='*.gif' --include='*.webp' --include='*.ico' --include='*.pdf' --include='*.txt' -e '<?php' -e '<?=' wp-content/uploads
   ```

   Binary images can hold the text by chance, so open each hit and read it.
3. [T1027] Search all PHP files for hidden code: `eval(`, `base64_decode(`, `gzinflate(`, `str_rot13(`, `assert(`, `create_function(`, `$_REQUEST` or `$_POST` passed to `include`, and very long lines of encoded text. Some legitimate plugins use these, so check each hit against the original package.
4. Look for hidden files and folders (names that start with a dot), folders with random names, and file names with two extensions. [T1564.001]
5. Look for plugin folders with a machine-made name or a name that copies a hosting, security or cache tool. A plugin you cannot trace to a vendor page, or one that the WordPress plugin directory does not know, needs an explanation. [T1036.005]

## 4. Scheduled tasks
1. [T1053] List WordPress scheduled events: `wp cron event list` or the free WP Crontab plugin from a clean copy. Look for event names you do not know, events that run every minute, and events whose hook is not defined by any installed plugin.
2. [T1053.003] Check the server cron table for the site user (`crontab -l`) and the host's control panel cron page. Look for any job that downloads and runs something.
3. Check whether `DISABLE_WP_CRON` is set in `wp-config.php` and whether a real cron job calls `wp-cron.php`. This is normal, but read the job. [T1053.003]

## 5. The options table and the database
Code stored in the database survives a file restore.

1. [T1059.007] Search the options table for script tags and external script addresses:

   ```
   wp db query "SELECT option_name FROM wp_options WHERE option_value LIKE '%<script%' OR option_value LIKE '%eval(%' OR option_value LIKE '%atob(%'"
   ```

   Replace the `wp_` prefix with yours. Read each hit. Widget text, theme custom HTML, header and footer code fields and analytics settings from plugins are common places.
2. [T1505] Check the `active_plugins` option against the plugin list on disk. A plugin that is active but whose folder you did not install is a finding.
3. [T1565.001] Search posts and pages for script tags, iframes and hidden links: `SELECT ID, post_title FROM wp_posts WHERE post_content LIKE '%<script%' OR post_content LIKE '%<iframe%'`.
4. Check the `siteurl` and `home` options, and the redirect or rewrite settings of any SEO or redirect plugin. [T1659]
5. Check database triggers: `SHOW TRIGGERS`. A trigger that rewrites rows is not part of a normal WordPress site. [T1546]

## 6. Notice feeds, update channels and other supply chain paths
Some plugin and theme vendors show notices or load settings from a remote address that the vendor controls. If that address or the vendor's account is taken over, every site that trusts it receives the attacker's content. You cannot detect this by reading your own files alone.

1. [T1195.002] List the plugins and themes you run and mark those that load remote notices, banners, licence checks or "news". Check the vendor's own security notices for each one. A vendor that has published a notice about a feed or update channel compromise tells you which versions and dates to check.
2. [T1189] Check the admin pages for unexpected script behaviour: new browser pop-ups, redirects after login, and requests from the admin area to domains you do not know. Open the browser developer tools on the dashboard and read the network list. Compare the domains with `feeds/indicators/domains.txt`. Do not visit them.
3. [T1059.007] If a vendor says a feed delivered script to administrator sessions, treat every administrator session in that period as exposed: revoke all sessions, reset passwords, and check for new accounts and new plugins created in that period (sections 1 and 3). [T1539]
4. [T1554] Remove plugins and themes you do not use. Each one is a path the vendor can change on your site.
5. [T1195.002] Keep automatic updates on for security releases, and read what changed in a major update from a vendor that has had an incident.

## 7. Verify plugins and themes against their source
1. [T1195.002] For each plugin, download the same version from the official directory or the vendor's page, and compare it with the server copy. `wp plugin verify-checksums --all` does this for plugins in the directory. `wp core verify-checksums` does it for WordPress itself.
2. [T1036.005] For plugins and themes that are not in the directory, get the package from the vendor again and compare with `diff -rq`.
3. Read every difference. Expect differences in settings files and cache folders. Do not accept a difference because the file date looks old, because attackers set dates back. [T1070.006]
4. Check the plugin and theme folders for files that are not in the original package. [T1505.003]

## 8. Look in the logs
1. [T1190] Search the web server access log for requests to PHP files in the uploads folder, to `mu-plugins`, and to files you did not deploy. A POST request to a file that normally takes only GET is worth reading.
2. [T1078] Search the log for requests to `wp-login.php` and `xmlrpc.php` with many attempts, and for a successful login that follows many failures.
3. [T1071.001] If you can read outbound connections, look for the server calling domains you do not know. Compare with `feeds/indicators/domains.txt`. Do not visit the domains.
4. [T1190] Keep the log lines you find. They are evidence (section 11).

## 9. Close the way in, then clean or rebuild
Decide between cleaning and rebuilding.

- Rebuild from a known good source if you found a web shell, a must-use plugin or a database change that you cannot fully explain, if the attacker had a working administrator account, or if you cannot say when the intrusion began. A rebuild means a new copy of WordPress core, plugins and themes from official sources, your own content from a backup that predates the intrusion, and new passwords and keys.
- Clean in place only if you found one small, fully explained change, you know how it got in, and you have closed that path. Cleaning in place is faster and carries more risk that something is left behind.

Steps for either path:

1. [T1190] Update WordPress core, every plugin and every theme. Remove every one you do not use. If an exploited product has no patch, remove it.
2. [T1078] Reset passwords for WordPress accounts, the database, hosting, FTP or SFTP, SSH and email accounts used for password resets. Do this from a device you trust.
3. [T1552.001] Replace the keys and salts in `wp-config.php` with new values from the WordPress salt generator. This logs out every user. Replace API keys that were stored in the site, including payment, mail and cloud keys.
4. [T1505.003] Delete the files you found, after you have copied them to your evidence folder. For a rebuild, replace the whole web root and keep only the uploads folder after you have checked it (section 3).
5. [T1098] Delete unknown users and application passwords, and remove unknown scheduled events.
6. [T1546] Clean the options table and any posts you found. Check again after a restore, because a database trigger or a stored script can bring the change back.
7. [T1222.002] Set file permissions so the web server cannot write to code folders. Turn off file editing in the admin area with `define('DISALLOW_FILE_EDIT', true);`.
8. [T1685] Do not turn off or replace security tools to make a cleaning run faster.

## 10. Check the data
Search your files, templates, database dump and custom HTML fields for each value in `feeds/indicators/domains.txt`, `feeds/indicators/hashes.txt`, `feeds/indicators/markers.txt`, `feeds/indicators/contracts.txt` and `feeds/indicators/keys.txt`, or read `feeds/indicators/indicators.json`. Do not visit the domains or call the addresses. They belong to attackers. Match them against your own data instead.

A match on a `critical` indicator supports the verdict "Affected". A match on a `watch` indicator supports "Exposed" or "Unknown". No match proves nothing, because the database lists only known, public campaigns.

## 11. What to preserve as evidence
- A full copy of the files and the database taken before cleaning, with the date and time and a checksum of the archive.
- The web server access and error logs, and the PHP and database logs, for as far back as you have them.
- A list of the files you removed or changed, with their original paths, sizes and dates.
- The list of users, plugins, scheduled events and options as you found them (screenshots or exported lists).
- Your own notes with times: what you saw, what you did and who did it.
- Store the copies offline and read-only, and do not work on the originals.

## 12. Who to notify
- Your hosting provider. They may hold logs you cannot see and may need to check other sites on the same account.
- Your payment provider or acquirer, if the site takes card payments or may have exposed card data.
- The vendor of any plugin or theme that was the way in. Use the vendor's security contact.
- Your own staff and any users whose data may have been exposed. Check with your data protection contact or adviser which notices you owe and by when. This guide does not give legal advice.
- Your national cyber security centre or police reporting service, if you want to report the crime.

## 13. After the work
1. [T1190] Keep watching the access logs for new requests to files you did not deploy, and for new files in the web root, for at least a few weeks.
2. [T1505.003] Set up file change monitoring or a daily comparison with a clean copy, and send the result to a person who reads it.
3. [T1485] Keep offline backups and test restoring from them.
4. [T1190] Write down what you checked, when, and what you found. If you report it to a payment provider, regulator or host, give them this record.
