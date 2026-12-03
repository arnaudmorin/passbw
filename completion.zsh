#compdef passbw
# zsh completion for passbw: source <(passbw completion zsh), or install as _passbw in $fpath
_passbw() {
	local -a commands names
	commands=(ls find show grep insert edit generate rm mv login lock completion help version)
	if ((CURRENT == 2)); then
		compadd -a commands
	else
		case $words[2] in
			find|search|grep|login|lock|help|version) return ;;
			completion) ((CURRENT == 3)) && compadd bash zsh; return ;;
		esac
	fi
	[[ $PREFIX == -* ]] && return
	names=("${(@f)$(passbw __complete 2>/dev/null)}")
	compadd -a names
}
if [[ $zsh_eval_context[-1] == loadautofunc ]]; then
	_passbw "$@"
else
	compdef _passbw passbw
fi
