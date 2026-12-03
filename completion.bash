# bash completion for passbw: source <(passbw completion)
_passbw() {
	local cur=${COMP_WORDS[COMP_CWORD]} cmd=${COMP_WORDS[1]} name
	local commands="ls find show grep insert edit generate rm mv login lock completion help version"
	COMPREPLY=()
	if ((COMP_CWORD == 1)); then
		COMPREPLY=($(compgen -W "$commands" -- "$cur"))
	else
		case $cmd in
			find|search|grep|login|lock|help|version) return ;;
			completion)
				((COMP_CWORD == 2)) && COMPREPLY=($(compgen -W "bash zsh" -- "$cur"))
				return ;;
		esac
	fi
	[[ $cur == -* ]] && return
	# The word as typed may be quoted or have escaped spaces.
	local typed=${cur//\\/}
	typed=${typed#[\"\']}
	while IFS= read -r name; do
		[[ $name == "$typed"* ]] || continue
		if [[ $cur == [\"\']* ]]; then
			COMPREPLY+=("$name")
		else
			COMPREPLY+=("$(printf %q "$name")")
		fi
	done < <(passbw __complete 2>/dev/null)
}
complete -F _passbw passbw
