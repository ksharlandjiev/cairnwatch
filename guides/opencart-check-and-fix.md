# Check and fix an OpenCart store you fear is compromised

This guide is for owners and administrators of OpenCart stores who think an attacker may have been on the server. It is general advice. It does not describe any single incident, and it does not name any weakness in any product.

Licence: CC BY 4.0, see `LICENSE.md`.

## Read this first
- This guide cannot tell you that a store is safe or clean. Finding nothing only means that the checks below found nothing. Write down what you checked and when.
- Work on a copy where you can. Before you change or delete anything, take a full copy of the files and the database and keep it offline. You may need it as evidence, and for your payment provider or a hosting support team.
- Close the way in first, then remove what the attacker left. If you remove files first, the attacker can come back through the same door.
- If you handle card data, tell your payment provider and acquirer early. Many have rules about reporting a suspected compromise.
- If you find a flaw in a product, report it to the vendor before you tell anyone else. See `CONTRIBUTING.md`, section "Responsible disclosure".

## 1. Compare the server with the version you deployed
1. If you deploy from git, run `git status` and `git diff` on the server copy. Any file that is changed or untracked and that you did not put there needs an explanation.
2. If you do not use git, download the official release archive for the exact version you run. Unpack it in a separate folder and compare it with the server, for example with `diff -rq release/upload/ /path/to/store/`. Do the same for each extension from its original package.
3. Expect differences in `config.php`, `admin/config.php`, uploaded images, caches and logs. Read every other difference.
4. Compare file contents, not only dates. Attackers set file dates back.
5. Search all PHP and template files for common signs of hidden code: `eval(`, `base64_decode(`, `gzinflate(`, `str_rot13(`, `assert(`, `preg_replace` with the `e` modifier, `create_function(`, `$_REQUEST` or `$_POST` passed to `include`, and very long lines of encoded text. Some of these are normal in a few extensions, so check each hit against the original package.

## 2. Look for PHP where PHP does not belong
1. List PHP files in the folders for images, uploads and downloads. In a default install these are `image/`, `system/storage/upload/`, `system/storage/download/` and any `documents/` or similar folder you added. Normal stores keep no PHP files there.

   ```
   find image/ documents/ -type f \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.php[0-9]' -o -iname '*.inc' \)
   ```

2. Look for PHP code inside files that are named like images or documents. Search for the PHP opening tag in files with image or document extensions:

   ```
   grep -rIl --include='*.jpg' --include='*.jpeg' --include='*.png' --include='*.gif' --include='*.webp' --include='*.ico' --include='*.pdf' --include='*.txt' -e '<?php' -e '<?=' image/ documents/
   ```

   Binary images can hold the text `<?php` by chance, so open each hit and read it.
3. Look for hidden files and folders (names that start with a dot) and for folders with random names.
4. Look at file names with two extensions, such as an image name followed by `.php`, and at names with unusual spaces or characters.

## 3. Check vQmod and the modification cache
OpenCart builds changed copies of core files from modifications. Attackers use this because a change there looks like part of the system.

1. List the files in `vqmod/vqcache/` (if you use vQmod) and in `system/storage/modification/`. Every file there should match a source file in the core or in an extension, in the same place. A file with no matching source, or in a sub-folder that the source does not have, needs a reason.
2. List the XML files in `vqmod/xml/` and `system/storage/` and in the modification table of the admin area. Each one should belong to an extension you know. Read the ones you do not know.
3. Look for PHP code in modification XML files that does more than change a few lines of a template or a language file.
4. Compare the cached output with a freshly built one (see section 12).

## 4. Look for unexpected PHP files in the web root and the admin folder
1. List all PHP files in the web root and in the admin folder and compare them with the release archive from section 1. The web root normally holds only a few (for example `index.php`, `config.php`). Any other PHP file there needs a reason.
2. Look for single-file file managers and similar tools. They are one large PHP file with a login form, often asking only for a password. They may carry a plain name such as an editor, a manager or a version number. Open any PHP file that you do not know and look for a password check, directory listing, upload, delete, edit and "run command" functions.
3. Look at recently changed files first:

   ```
   find . -type f -name '*.php' -mtime -60 -not -path './system/storage/*'
   ```

   Change the number of days to cover the time since the last deployment you trust.
4. Also check `index.php`, `config.php`, `admin/index.php`, the `.htaccess` file, the `system/startup.php` file and the files in `system/library/` and `catalog/controller/startup/` and `admin/controller/startup/`. Attackers add a small include at the top of files that are always loaded.

## 5. One-shot shells delete themselves: read the access logs
Some attacker scripts run once and then remove themselves. The file is gone, but the web server log keeps the request.

1. Collect the access logs for as far back as you have them, and the logs of any proxy or CDN in front of the store.
2. Look for successful requests (status 200) to `.php` files that no longer exist on disk. Build a list of all requested `.php` paths from the log and compare it with the files on disk.
3. Look for POST requests to unusual paths, followed within minutes by a new file in the same folder or by a request to a path that did not exist before.
4. Look for requests that contain `../`, `..%2f`, `%2e%2e` or a long encoded string in the query or in the path. Check the folders that a request tried to reach.
5. Look for the same address that requests many different paths in a short time, or that requests only one PHP file many times.
6. Write down the first and the last time an unknown file or address appears. The first time is the earliest date from which you should distrust everything, including backups.

## 6. Check for leftovers that leak information
1. Look in the web root and its sub-folders for backups of configuration files: names ending in `.bak`, `.old`, `.orig`, `.save`, `.swp`, `~` or `.txt`, such as a copy of `config.php`. Anyone who can download such a file can read your database password.
2. Look for `phpinfo` pages (a file that prints the server settings) and for `php.ini` or `.user.ini` files in the web root. Remove the phpinfo pages. Read any `php.ini` or `.user.ini`, because attackers use them to load a file before every request (`auto_prepend_file`).
3. Look for database dumps and archives (`.sql`, `.zip`, `.tar.gz`) in any folder that the web server serves.
4. Check that `system/storage/` is outside the web root. If it is inside the web root, move it out and update the paths in `config.php` and `admin/config.php`.

## 7. Hide the admin area
1. Move the admin folder to a name that is hard to guess, or put it behind a secret key in the address, or allow only known IP addresses (or a VPN) to reach it. Use at least one of these, and use a second one if you can.
2. Cover every route that leads to authentication, not only the login page. This includes the forgotten password and password reset routes. These must also need the secret key or be limited to your addresses. Test them from outside your network.
3. Turn on two-factor authentication for the admin area if your version or an extension supports it.
4. Use a long, unique password for every admin user.

## 8. Deny script execution in folders that hold uploads
A store has no reason to run PHP from image and download folders. With Apache, put a `.htaccess` file in each such folder: `image/`, `documents/` (if it exists), `vqmod/` and `system/storage/` (the last should be outside the web root anyway). Adapt the rules to your Apache version, and test that images still load:

```
# Apache 2.4
<FilesMatch "\.(?i:php[0-9]?|phtml|phar|inc)$">
    Require all denied
</FilesMatch>
php_flag engine off
```

The `php_flag` line works only when PHP runs as an Apache module. With PHP-FPM or on nginx, use the equivalent in the server configuration: for nginx, a `location` block for these folders that returns `403` for `.php` requests and does not pass them to PHP. Ask your host if you are not sure. Then test: place a harmless text file called `test.php` in the folder, request it from a browser, and expect a `403` or a download of the text, never a PHP result. Delete the test file.

## 9. Change every credential and assume the data was copied
Do this after you have closed the way in (sections 1 to 8), or the new passwords may be read by the same attacker.

1. Change the database password and update `config.php` and `admin/config.php`.
2. Change all admin passwords, and the hosting panel, SSH, SFTP, FTP and control-panel passwords. Remove unused accounts and old SSH keys.
3. Change or revoke the keys and secrets of payment providers, shipping, mail, search and any other service in the store settings. Request new API keys from the provider where needed.
4. Assume that the whole database was copied: customer names, addresses, email addresses, order history and password hashes. Decide with advice what you must tell your customers and the data protection authority in your country, and in what time. Many regions set a short deadline after you learn of a breach.
5. Ask customers to change passwords if they reuse them elsewhere. Force every admin user to log in again by clearing the session data.

## 10. Look for recent changes in the database
An attacker with admin access, or with database access, can make changes that no file check shows. Look at the tables in your database (the prefix is `oc_` by default) and compare them with what you expect. Code stored in the database is not touched when you restore files, so a skimmer kept there comes back after a clean file restore. Check this section even if the file checks found nothing, and repeat it after every restore.

1. Admin users (`user`): new users, changed email addresses, recent logins (`date_added`, `ip`, `status`).
   API users (`api`, and `api_ip` for the addresses they may use) need the same check: an unknown API user with a valid key is a way back in.
2. User groups (`user_group`): a group with more permissions than before, or an unknown group.
3. Settings (`setting`): changes to the header and footer code, custom scripts, analytics fields, payment and mail settings, and the maintenance and admin fields. Header and footer code and the analytics code field are printed on the page as raw HTML, so a script tag there runs on every page, including checkout. Look for `<script`, `base64`, `atob(`, `eval(` and `fromCharCode`, also in the theme and layout settings.
4. Modifications (`modification`): entries you do not know, and the XML in them.
5. Events (`event`): any event that runs code you do not recognise. In OpenCart 4 and later, events can run code before or after almost any action.
6. Extensions and their settings (`extension`, `module`): modules you did not install.
7. Layout, banner, information page and custom HTML fields (`layout_module`, `banner_image`, `information_description`, `product_description`, `category_description`): script tags and encoded strings. Search these fields for `<script`, `atob(`, `eval(` and `fromCharCode`.
8. Search the whole dump for text that you do not expect in a database (the strings in section 1, point 5, and the indicators in section 13).

## 11. Remove what you found
1. Remove the malicious entries from the database as well as the files (section 10), because a file restore does not remove them. Restore changed core files from the official release archive or from your git history before the first sign of the compromise. Do not restore from a backup made after that date.
2. Delete unknown files only after you have made your offline copy, and note their names and dates for your records.
3. Reinstall extensions from their original packages, or remove the ones you do not use. Remove extensions that are no longer maintained.
4. Update OpenCart, its extensions and the PHP version to supported releases. Remove old copies of the store, test installs and staging sites from the same server or account, because a forgotten copy is a common way back in.
5. Check the other sites on the same hosting account. A shared account means shared access.

## 12. Refresh the modifications after you deploy
After you restore files or change extensions, rebuild the modification cache so that it matches the files on disk: in the admin area open the extension installer or modifications page and use the refresh action, then delete the old cached files in `vqmod/vqcache/` and `system/storage/modification/` and let them build again. Clear the theme cache as well. Then repeat section 3 and compare the output with the earlier one.

## 13. Match against the Cairnwatch records
Some card skimmers and loaders in the database affect OpenCart stores. Each record has check steps, fix steps and a list of indicators with public sources:

- `CW-C-0002`: a fake checkout overlay that looks like an analytics snippet on OpenCart checkouts. Record: `data/campaigns/CW-C-0002.json`. Survives a file restore: unknown.
- `CW-C-0003`: a skimmer appended to a shop script, with settings read from a contract (OpenCart, PrestaShop, WordPress). Record: `data/campaigns/CW-C-0003.json`. Survives a file restore: unknown.
- `CW-C-0006`: a WebRTC card skimmer loaded through third-party scripts and shop theme files (OpenCart, PrestaShop and others). Record: `data/campaigns/CW-C-0006.json`. Survives a file restore: unknown.
- `CW-C-0007`: a WebRTC skimmer loader presented as a chat library. Record: `data/campaigns/CW-C-0007.json`. Survives a file restore: unknown.

"Survives a file restore" says whether the record's public sources show that the code can come back after you restore the files. "Unknown" means no source says, so check the database and external script settings anyway (section 10). Each campaign page on the website shows the same field.

Search your theme files, templates, custom HTML fields, header and footer code, and the database dump for each value in the indicator files `feeds/indicators/domains.txt`, `feeds/indicators/contracts.txt`, `feeds/indicators/hashes.txt`, `feeds/indicators/keys.txt` and `feeds/indicators/markers.txt`, or read `feeds/indicators/indicators.json`. Do not visit the domains or call the addresses. They belong to attackers. Match them against your own data instead.

A match on a `critical` indicator supports the verdict "Affected". A match on a `watch` indicator supports "Exposed" or "Unknown". No match proves nothing, because the database lists only known, public campaigns.

## 14. After the work
1. Keep watching the access logs for new requests to files that you did not deploy, and for new files in the web root, for at least a few weeks.
2. Set up file change monitoring or a daily comparison with your git or release copy, and send the result to a person who reads it.
3. Keep offline backups, and test restoring from them.
4. Write down what you checked, when, and what you found. If you report it to a payment provider, a regulator or your host, give them this record.
