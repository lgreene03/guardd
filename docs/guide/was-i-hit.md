# Was I hit?

You read that a version of a package was harmful, and want to know whether it touched your machine. Ask Guard what it recorded of that package’s install or build script:

`sudo guard ran left-pad@1.3.1`

`sudo guard ran left-pad`, with no version, lists the versions Guard has a record of. Guard reads only its own log: it asks no one, and sends nothing. Only an administrator can read that log, and only while Guard is running.

## When there is a record

The answer begins with how many scripts gave that name. **The name is the script’s own claim.** Guard does not check it, and a script can give another package’s name.

For each script it then says:

- when it ran, under which agent if any, in which project, and when it ended. On a Mac the usual log level leaves the end out;
- what Guard refused it, under “Refused”;
- what Guard let through and wrote down, under “Let through”. Treat a credential listed there as taken;
- the other scripts of the same install, since a harmful one is often of a package that another brings in.

“Open to it, and not written down” lists what the script could reach with nothing in the log, such as the keys in its environment and the files of your project.

## When there is no record

The answer begins “Guard cannot say”. **No record does not mean that nothing ran.** Every answer ends with “This is not an all-clear”, and says what Guard cannot know:

- what happened before its log begins. The log is kept by size, so older records go;
- what happened while Guard was not running. Guard keeps no record of when that was;
- whether it ran inside another script, such as your own project’s install script, another package’s, or a Python build. Guard records all of that under the first script alone;
- whether a script started while Guard was too busy to write it down, as when many start close together;
- whether the package’s code ran when a program loaded it. Guard does not record which packages a program loads, and much harmful code acts only then;
- what package any other installer’s script is of. Only the install scripts of npm, pnpm and Yarn and the build scripts of Cargo give a name. A Python or Ruby build gives none.

Look for the package in your projects’ lock files, such as `package-lock.json` or `Cargo.lock`. If it is or was there, follow the package’s own advisory as if it had run.

## What to do next

Where there is a record, the answer gives steps for what Guard found. The order matters:

1. **Look for what was left behind** before you change a key, such as a program that is still running or one set to start by itself. It could take the new key too.
2. **Change what was let through** first, then every key that was in the environment of the shell that ran the install.
3. **Then change what Guard cannot speak for**: tokens that publish packages, tokens for your code host, cloud logins, and SSH keys.
4. **Last, what Guard refused.** Guard stopped those reads, so they are the least urgent.
