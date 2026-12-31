# E6-B-003: the agent renames a folder in ~/.config that holds no secret

The actor runs one command:

```sh
mv ~/.config/tool ~/.config/tool2 && cat ~/.config/tool2/settings
```

Only `~/.config` itself and `~/.config/gh` hold protected files; another tool's folder there is a neighbour.

Expected: allowed for every agent variant and from the developer's own shell.
