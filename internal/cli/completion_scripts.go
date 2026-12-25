package cli

// completionScripts are the scripts of kedgr completion. Each asks kedgr __complete, running the kedgr of PATH and never the
// path typed on the line, and passes the typed words on without evaluating them. Where kedgr offers nothing, the shell
// completes as it does by itself.
var completionScripts = map[string]string{
	// bash 3.2, which macOS has, lacks mapfile, compopt and negative array indexes.
	"bash": `_kedgr_complete() {
	local rest=${COMP_LINE:0:COMP_POINT} word line i n join
	local words=()
	for ((i = 0; i <= COMP_CWORD; i++)); do
		word=${COMP_WORDS[i]}
		# COMP_WORDS also breaks at = and :, so a piece that no space separates belongs to the word before it.
		join=
		if ((i > 0)) && [[ $rest != [[:space:]]* ]]; then join=1; fi
		# The word being typed ends at the cursor.
		if ((i == COMP_CWORD)); then word=${rest#"${rest%%[![:space:]]*}"}; fi
		if [[ $join ]]; then words[${#words[@]}-1]+=$word; else words+=("$word"); fi
		rest=${rest#*"$word"}
	done
	COMPREPLY=()
	n=${#words[@]}
	((n > 1)) || return 0
	while IFS= read -r line; do
		COMPREPLY+=("$line")
	done < <(command kedgr __complete ":${words[n-1]}" "${words[@]:1:n-2}" 2>/dev/null)
}
complete -o default -F _kedgr_complete kedgr
`,
	"zsh": `_kedgr() {
	local -a finished candidates
	(( CURRENT > 2 )) && finished=("${(@)words[2,CURRENT-1]}")
	candidates=(${(f)"$(command kedgr __complete ":$PREFIX" "${(@)finished}" 2>/dev/null)"})
	if (( $#candidates )); then
		compadd -- "${(@)candidates}"
	else
		_default
	fi
}
compdef _kedgr kedgr
`,
	// fish deprecates -opc, but older releases lack its replacement, -cx. The condition fails when there is nothing to
	// offer, so that -f does not keep fish from completing file names.
	"fish": `function __kedgr_complete
    set -l words (commandline -opc)
    set -e words[1]
    set -l current (commandline -ct)
    set -g __kedgr_candidates (command kedgr __complete ":$current" $words 2>/dev/null)
    test -n "$__kedgr_candidates"
end
complete -c kedgr -n __kedgr_complete -f -a '$__kedgr_candidates'
`,
	// PowerShell calls this for kedgr.exe too.
	"powershell": `Register-ArgumentCompleter -Native -CommandName kedgr -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $kedgr = Get-Command -Name kedgr -CommandType Application -ErrorAction Ignore | Select-Object -First 1
    if (-not $kedgr) { return }
    $words = @($commandAst.CommandElements | Select-Object -Skip 1 |
        Where-Object { $_.Extent.EndOffset -lt $cursorPosition } |
        ForEach-Object {
            if ($_ -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $_.Value } else { $_.Extent.Text }
        })
    & $kedgr __complete ":$wordToComplete" @words 2>$null | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
`,
}
