# passbw

Like [pass](https://www.passwordstore.org/), but for
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) / Bitwarden.

## Install

    make install
    passbw login

`make install` sets up completion for your shell, bash or zsh. With zsh, add
this to `~/.zshrc` before `compinit`:

    fpath+=~/.local/share/zsh/site-functions

## Use

    passbw                        # list everything
    passbw find git
    passbw show Web/GitHub
    passbw -c Web/GitHub          # copy the password
    passbw -cusername Web/GitHub  # copy another field
    passbw edit Web/GitHub
    passbw lock

See `passbw help` for the rest.

Items are edited as text:

    the password
    username: alice
    url: https://github.com
    any field: value

    Notes, after an empty line.

## Menu

`passbw-menu` picks an item with rofi (or dmenu) and copies its password, or its
username with Alt+u. For i3:

    bindsym $mod+p exec --no-startup-id ~/go/bin/passbw-menu

## Configuration

`~/.config/passbw/config.json`, created by `passbw login`. The vault locks after
15 minutes without use, see `lock_timeout`.
