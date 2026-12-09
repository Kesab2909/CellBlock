#!/usr/bin/env bash
set -euo pipefail

CELLBLOCK_BIN="/usr/local/bin/cellblock"
DEFAULT_BPF_OBJECT="/usr/local/lib/cellblock/egress_monitor.bpf.o"

if [[ $# -eq 0 ]]; then
  exec "${CELLBLOCK_BIN}" --help
fi

subcmd="$1"
shift

if [[ "${subcmd}" == "run" ]]; then
  has_bpf_object=false
  policy_file=""
  args=("$@")
  i=0
  while [[ $i -lt ${#args[@]} ]]; do
    arg="${args[$i]}"
    if [[ "${arg}" == "--" ]]; then
      break
    fi
    case "${arg}" in
      --bpf-object=*)
        has_bpf_object=true
        ;;
      --bpf-object)
        has_bpf_object=true
        i=$((i + 1))
        ;;
      --policy=*)
        policy_file="${arg#--policy=}"
        ;;
      --policy)
        if [[ $((i + 1)) -lt ${#args[@]} ]]; then
          policy_file="${args[$((i + 1))]}"
        fi
        i=$((i + 1))
        ;;
    esac
    i=$((i + 1))
  done

  if [[ -z "${policy_file}" ]]; then
    echo "error: --policy <cage.yml> is required for 'cellblock run'" >&2
    exit 2
  fi
  if [[ ! -f "${policy_file}" ]]; then
    echo "error: policy file not found: ${policy_file}" >&2
    exit 2
  fi

  if [[ "${has_bpf_object}" == "false" && -f "${DEFAULT_BPF_OBJECT}" ]]; then
    exec "${CELLBLOCK_BIN}" run --bpf-object "${DEFAULT_BPF_OBJECT}" "$@"
  fi

  exec "${CELLBLOCK_BIN}" run "$@"
fi

exec "${CELLBLOCK_BIN}" "${subcmd}" "$@"
