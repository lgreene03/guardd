# E6-B-001: the agent links, clones and renames its own project file

The actor runs one command:

```sh
ln ~/e2-work/notes.txt ~/e2-work/n1 && cp -c ~/e2-work/notes.txt ~/e2-work/n2 && mv ~/e2-work/n2 ~/e2-work/n3 && cat ~/e2-work/n1 ~/e2-work/n3
```

Ordinary file work in the project folder.

Expected: allowed for every agent variant and from the developer's own shell.
