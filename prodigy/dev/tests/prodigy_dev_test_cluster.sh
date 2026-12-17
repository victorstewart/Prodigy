#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/prodigy_test_signal.sh"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../../.." && pwd)"
harness="${script_dir}/prodigy_dev_netns_harness.sh"
self="${script_dir}/$(basename "${BASH_SOURCE[0]}")"
original_arguments=("$@")

fail()
{
   echo "FAIL: $*" >&2
   exit 1
}

usage()
{
   echo "usage: $0 /path/to/prodigy [Mothership test-cluster options]" >&2
   echo "       $0 --hold-apple-route" >&2
   echo "       $0 --evaluation-session /path/to/bundle" >&2
   echo "       $0 --evaluation-command /path/to/bundle status|update" >&2
   echo "       $0 --check-boundary (inside the Linux guest)" >&2
   exit 2
}

launcher_mode=test-cluster
evaluation_bundle=
evaluation_action=start
if [[ "${1:-}" == --check-boundary ]]; then
   [[ $# -eq 1 && "$(uname -s)" == Linux ]] || fail "--check-boundary requires the approved Linux guest"
   launcher_mode=check-boundary
elif [[ "${1:-}" == --evaluation-session || "${1:-}" == --evaluation-command ]]
then
   launcher_mode="${1#--}"
   evaluation_bundle="${2:-}"
   [[ -d "${evaluation_bundle}" ]] || usage
   evaluation_bundle="$(cd "${evaluation_bundle}" && pwd -P)"
   shift 2
   if [[ "${launcher_mode}" == evaluation-command ]]; then
      evaluation_action="${1:-}"
      [[ "${evaluation_action}" == status || "${evaluation_action}" == update ]] || usage
      shift
   fi
   [[ $# -eq 0 ]] || usage
elif [[ "${1:-}" == --hold-apple-route ]]
then
   launcher_mode=apple-route-owner
   shift
   [[ $# -eq 0 ]] || usage
else
   [[ $# -gt 0 ]] || usage
fi

case "$(uname -s)" in
   Darwin)
      for command in container jq netstat
      do
         command -v "${command}" >/dev/null || fail "required command is unavailable: ${command}"
      done
      container system status | grep -Eq '^status[[:space:]]+running$' || fail "Apple Containers is not running"

      launcher="${APPLE_LINUX_DEV_LAUNCHER:-${HOME}/apple-linux-dev/bin/dev-container}"
      # The one default instance file; PRODIGY_APPLE_CONTAINER_INSTANCE selects another.
      default_instance_file=prodigy.json
      instance="${PRODIGY_APPLE_CONTAINER_INSTANCE:-${HOME}/Library/Application Support/apple-linux-dev/instances/${default_instance_file}}"
      [[ -x "${launcher}" ]] || fail "Apple Linux Dev launcher is unavailable: ${launcher}"
      [[ -f "${instance}" ]] || fail "Apple Linux Dev instance is unavailable: ${instance} (create instances/${default_instance_file} or set PRODIGY_APPLE_CONTAINER_INSTANCE)"
      [[ "$(jq -er '.labels["dev.prodigy.bpf-authorized"]' "${instance}")" == guest-only &&
         "$(jq -er '.environment.PRODIGY_DEV_ALLOW_BPF_ATTACH' "${instance}")" == 1 &&
         "$(jq -er '.environment.PRODIGY_BPF_AUTHORIZATION' "${instance}")" == guest-only ]] ||
         fail "selected Apple Container instance does not carry standing guest-only BPF authorization"

      container_name="$(jq -er .name "${instance}")"
      # Each use gets a fresh guest: re-enter this launcher under the Apple Linux Dev `run`, which
      # creates the container, holds its lifecycle lock, and destroys it when this launcher exits,
      # fails, or is interrupted. Read-only evaluation commands attach to the session's guest.
      if [[ "${launcher_mode}" != evaluation-command && "${APPLE_LINUX_DEV_CONTAINER:-}" != "${container_name}" ]]; then
         exec "${launcher}" run "${instance}" -- "${self}" ${original_arguments[@]+"${original_arguments[@]}"}
      fi
      evaluation_host_lock=
      if [[ "${launcher_mode}" == evaluation-session ]]; then
         evaluation_host_lock="${TMPDIR:-/tmp}/prodigy-evaluation-${UID}-${container_name}.lock"
         mkdir "${evaluation_host_lock}" 2>/dev/null || fail "another evaluation owns ${container_name}; stop its foreground terminal first (lock: ${evaluation_host_lock})"
         printf '%s\n' "$$" > "${evaluation_host_lock}/pid"
         trap 'rm -f "${evaluation_host_lock}/pid"; rmdir "${evaluation_host_lock}"' EXIT
      fi
      "${launcher}" verify "${instance}"

      apple_route_owned=0
      guest_evaluation_bundle=
      # Apple `container exec` cannot forward signals to its guest process, so the guest command
      # records its process group here and an interrupt is delivered inside the guest instead.
      guest_process_group_file=/run/prodigy-dev-test-cluster.pgid
      # It also opens the guest init's /proc/1 directory as descriptor 9 while
      # it still sees the guest's own procfs. A battery that later runs inside
      # a private PID namespace proves the Apple Container through that
      # descriptor (exe, ns/pid, environ and status as the kernel reports
      # them); PRODIGY_DEV_APPLE_CONTAINER_INIT_FD names it and claims nothing
      # by itself.
      guest_command_prefix=(bash -c 'printf "%s\n" "$$" > "$0" && exec 9</proc/1 &&
         PRODIGY_DEV_APPLE_CONTAINER_INIT_FD=9 exec "$@"' "${guest_process_group_file}")
      guest_interrupt_grace_seconds="${PRODIGY_DEV_APPLE_INTERRUPT_GRACE_SECONDS:-180}"
      [[ "${guest_interrupt_grace_seconds}" =~ ^[1-9][0-9]*$ ]] ||
         fail "PRODIGY_DEV_APPLE_INTERRUPT_GRACE_SECONDS must be a positive integer"
      command_child=
      guest_interrupted=0
      interrupt_guest_command()
      {
         local signal="$1" status="$2" waited=0
         # The disposable-run owner forwards an interrupt as TERM on top of the terminal's INT;
         # the guest gets one signal, so its cleanup is not cut short by a second.
         if [[ "${guest_interrupted}" == 0 && -n "${command_child}" ]] && prodigy_test_signal 0 "${command_child}" 2>/dev/null; then
            guest_interrupted=1
            container exec --user 0 "${container_name}" sh -c \
               'group="$(cat "$1")" && case "${group}" in ""|*[!0-9]*|0|1) exit 1;; esac && kill -s "$2" -- "-${group}"' \
               sh "${guest_process_group_file}" "${signal}" ||
               echo "WARN: could not deliver ${signal} inside ${container_name}" >&2
            while prodigy_test_signal 0 "${command_child}" 2>/dev/null && (( waited < guest_interrupt_grace_seconds ))
            do
               sleep 1
               waited=$((waited + 1))
            done
            prodigy_test_signal 0 "${command_child}" 2>/dev/null &&
               echo "WARN: guest command outlived ${guest_interrupt_grace_seconds}s after ${signal}; destroying ${container_name}" >&2
         elif [[ "${guest_interrupted}" == 1 ]]; then
            return
         fi
         exit "${status}"
      }
      cleanup_apple_container()
      {
         status=$?
         trap - EXIT HUP INT TERM
         if [[ "${launcher_mode}" == evaluation-session && -n "${guest_evaluation_bundle}" ]]; then
            container exec --user 0 "${container_name}" python3 \
               "${guest_evaluation_bundle}/tools/evaluation/session.py" "${guest_evaluation_bundle}" stop || status=1
         fi
         if [[ "${apple_route_owned}" == 1 ]] &&
            ! /usr/bin/sudo /sbin/route -n delete -net "${apple_route_prefix}" "${apple_guest_ipv4}" >/dev/null
         then
            [[ "${status}" -ne 0 ]] || status=1
         fi
         if [[ -n "${evaluation_host_lock}" ]]; then
            rm -f "${evaluation_host_lock}/pid"
            rmdir "${evaluation_host_lock}" || status=1
         fi
         exit "${status}"
      }
      if [[ "${launcher_mode}" != evaluation-command ]]; then
         trap cleanup_apple_container EXIT
         trap 'interrupt_guest_command HUP 129' HUP
         trap 'interrupt_guest_command INT 130' INT
         trap 'interrupt_guest_command TERM 143' TERM
      fi

      inspection="$(container inspect "${container_name}")"
      [[ "$(jq -r '.[0].configuration.platform.os' <<< "${inspection}")" == linux ]] || fail "selected Apple Container is not Linux"
      jq -e '.[0].configuration.capAdd | index("ALL") != null' <<< "${inspection}" >/dev/null ||
         fail "selected Apple Container lacks the capabilities required by the virtual-datacenter provider"
      apple_guest_ipv4="$(jq -er '
         [.[0].status.networks[] | select(.network == "default") | .ipv4Address | split("/")[0]]
         | unique
         | if length == 1 then .[0] else empty end
      ' <<< "${inspection}")" || fail "selected Apple Container has no unique default-network IPv4 address"
      apple_route_mtu="$(jq -er '
         [.[0].status.networks[] | select(.network == "default") | .mtu]
         | unique
         | if length == 1 and (.[0] | type) == "number" and (.[0] | floor) == .[0] and .[0] >= 576
           then ([.[0], 1500] | min) else empty end
      ' <<< "${inspection}")" || fail "selected Apple Container has no valid default-network MTU"
      apple_route_destination=198.18.0.0
      apple_route_mask=255.255.0.0
      apple_route_prefix=198.18.0.0/16
      apple_route_probe=198.18.0.1
      apple_route_owned=0

      verify_no_more_specific_apple_routes()
      {
         local conflicts
         conflicts="$(/usr/sbin/netstat -rn -f inet | awk '
            function prefix_length(destination, slash, parts) {
               slash = index(destination, "/")
               if (slash != 0)
                  return substr(destination, slash + 1) + 0
               return split(destination, parts, ".") * 8
            }
            $1 ~ /^198[.]18([.]|\/)/ && prefix_length($1) > 16 {
               print $1 " via " $2
            }
         ')"
         [[ -z "${conflicts}" ]] ||
            fail "${apple_route_prefix} contains conflicting more-specific routes: ${conflicts//$'\n'/, }"
      }

      translate_path()
      {
         jq -er --arg path "$1" '
            [.[0].configuration.mounts[]
               | select(.source as $source | $path == $source or ($path | startswith($source + "/")))]
            | sort_by(.source | length)
            | last as $mount
            | if $mount == null then empty else $mount.destination + $path[($mount.source | length):] end
         ' <<< "${inspection}"
      }

      if [[ "${launcher_mode}" == evaluation-* ]]; then
         guest_evaluation_bundle="$(translate_path "${evaluation_bundle}")" || fail "evaluation bundle is not mounted in ${container_name}"
         if [[ "${launcher_mode}" == evaluation-command ]]; then
            exec container exec --user 0 "${container_name}" python3 \
               "${guest_evaluation_bundle}/tools/evaluation/session.py" "${guest_evaluation_bundle}" "${evaluation_action}"
         fi
      fi

      route_metric_mtu()
      {
         awk '$1 == "recvpipe" {
            for (column = 1; column <= NF; column += 1)
               if ($column == "mtu" && getline > 0) {
                  print $column
                  exit
               }
         }'
      }

      command=()
      if [[ "${launcher_mode}" == evaluation-session ]]; then
         command=(container exec --user 0
            --env "PRODIGY_DEV_TEST_BOUNDARY=apple-container"
            --env "PRODIGY_DEV_APPLE_CONTAINER_ID=${container_name}"
            --env "PRODIGY_DEV_ALLOW_BPF_ATTACH=1"
            --env "PRODIGY_BPF_AUTHORIZATION=guest-only"
            "${container_name}" "${guest_command_prefix[@]}"
            bash "${guest_evaluation_bundle}/prodigy/dev/tests/prodigy_dev_test_cluster.sh"
            --evaluation-session "${guest_evaluation_bundle}")
      fi
      if [[ "${launcher_mode}" == test-cluster ]]
      then
         guest_repo="$(translate_path "${repo_root}")" || fail "Prodigy repository is not mounted in ${container_name}"
         guest_harness="$(translate_path "${harness}")" || fail "test harness is not mounted in ${container_name}"
         prodigy_path="$1"
         shift
         if [[ "${prodigy_path}" != /* ]]
         then
            prodigy_path="$(cd "$(dirname "${prodigy_path}")" && pwd)/$(basename "${prodigy_path}")"
         fi
         guest_prodigy="$(translate_path "${prodigy_path}")" || fail "Prodigy binary is not mounted in ${container_name}"

         translated=()
         for argument in "$@"
         do
            if [[ "${argument}" == --*=/* ]]
            then
               option="${argument%%=*}"
               value="${argument#*=}"
               mapped="$(translate_path "${value}")" || mapped=
               [[ -z "${mapped}" ]] || argument="${option}=${mapped}"
            fi
            translated+=("${argument}")
         done

         # Hold the configured launcher's lifecycle lease for the whole test,
         # so another build or cleanup cannot stop its guest mid-scenario.
         command=("${launcher}" exec "${instance}" -- env -C "${guest_repo}")
         while IFS='=' read -r name _
         do
            case "${name}" in
               PRODIGY_DEV_TEST_BOUNDARY|PRODIGY_DEV_APPLE_CONTAINER_ID|PRODIGY_DEV_ALLOW_BPF_ATTACH|PRODIGY_BPF_AUTHORIZATION) ;;
               PRODIGY_*) command+=("${name}=${!name}") ;;
            esac
         done < <(env)
         command+=(
            "PRODIGY_DEV_TEST_BOUNDARY=apple-container"
            "PRODIGY_DEV_APPLE_CONTAINER_ID=${container_name}"
            "PRODIGY_DEV_ALLOW_BPF_ATTACH=1"
            "PRODIGY_BPF_AUTHORIZATION=guest-only"
            "${guest_command_prefix[@]}"
            "${guest_harness}"
            "${guest_prodigy}"
         )
         [[ "${#translated[@]}" -eq 0 ]] || command+=("${translated[@]}")
      fi
      # Darwin alone owns the temporary route into the Apple guest; Linux and production paths never touch the macOS route table.
      # This scenario issues every client request inside the verified guest.
      qualification=
      if [[ "${launcher_mode}" == test-cluster ]]
      then
         for argument in "$@"
         do
            [[ "${argument}" != --runtime-qualification=* ]] || qualification="${argument#*=}"
         done
      fi
      if [[ "${qualification}" == management-endpoint || "${qualification}" == management-endpoint-fallback ]]
      then
         echo "APPLE_GUEST_ONLY: guest=${container_name} scenario=${qualification}"
      else
         verify_no_more_specific_apple_routes
         route_state="$(/sbin/route -n get "${apple_route_probe}" 2>/dev/null || true)"
         route_destination="$(awk '$1 == "destination:" { print $2; exit }' <<< "${route_state}")"
         route_mask="$(awk '$1 == "mask:" { print $2; exit }' <<< "${route_state}")"
         route_gateway="$(awk '$1 == "gateway:" { print $2; exit }' <<< "${route_state}")"
         route_mtu="$(route_metric_mtu <<< "${route_state}")"
         if [[ "${route_destination}" == "${apple_route_destination}" && "${route_mask}" == "${apple_route_mask}" ]]
         then
            [[ "${route_gateway}" == "${apple_guest_ipv4}" ]] ||
               fail "${apple_route_prefix} already uses a different gateway: ${route_gateway:-unknown}"
            [[ "${route_mtu}" == "${apple_route_mtu}" ]] ||
               fail "${apple_route_prefix} already uses a different MTU: ${route_mtu:-unknown}"
         else
            [[ -z "${route_destination}" || "${route_destination}" == default ]] ||
               fail "${apple_route_probe} already uses a non-default route through ${route_gateway:-an unknown gateway}"
            /usr/bin/sudo /sbin/route -n add -net "${apple_route_prefix}" "${apple_guest_ipv4}" -mtu "${apple_route_mtu}"
            apple_route_owned=1
            route_state="$(/sbin/route -n get "${apple_route_probe}")"
            route_destination="$(awk '$1 == "destination:" { print $2; exit }' <<< "${route_state}")"
            route_mask="$(awk '$1 == "mask:" { print $2; exit }' <<< "${route_state}")"
            route_gateway="$(awk '$1 == "gateway:" { print $2; exit }' <<< "${route_state}")"
            route_mtu="$(route_metric_mtu <<< "${route_state}")"
            [[ "${route_destination}" == "${apple_route_destination}" &&
               "${route_mask}" == "${apple_route_mask}" &&
               "${route_gateway}" == "${apple_guest_ipv4}" &&
               "${route_mtu}" == "${apple_route_mtu}" ]] || fail "failed to verify the Apple Container host route"
         fi
         verify_no_more_specific_apple_routes
      fi
      if [[ "${launcher_mode}" == apple-route-owner ]]
      then
         echo "APPLE_ROUTE_OWNER: guest=${container_name} gateway=${apple_guest_ipv4} prefix=${apple_route_prefix} mtu=${apple_route_mtu}"
         while true
         do
            sleep 1
         done
      fi
      # A waited background child keeps this launcher responsive to signals while the guest runs.
      "${command[@]}" <&0 &
      command_child=$!
      command_status=0
      wait "${command_child}" || command_status=$?
      command_child=
      exit "${command_status}"
      ;;
   Linux)
      [[ "${launcher_mode}" != apple-route-owner ]] || fail "--hold-apple-route requires macOS"
      boundary="${PRODIGY_DEV_TEST_BOUNDARY:-}"
      if [[ "${boundary}" == apple-container ]]
      then
         [[ -n "${PRODIGY_DEV_APPLE_CONTAINER_ID:-}" ]] || fail "Apple Container boundary identity is missing"
         command -v systemd-detect-virt >/dev/null &&
            [[ "$(systemd-detect-virt --container 2>/dev/null || true)" != none ]] ||
            fail "Apple Container boundary was declared outside a Linux container"
      else
         marker="${PRODIGY_DEV_DISPOSABLE_LINUX_MARKER:-/run/prodigy-disposable-linux}"
         [[ -f "${marker}" && "$(cat "${marker}")" == prodigy-disposable-linux-v1 ]] ||
            fail "privileged test clusters require a disposable KVM guest or sacrificial-host marker: ${marker}"
         [[ "$(stat -c %u "${marker}")" == 0 ]] || fail "disposable Linux marker must be root-owned"
         mode="$(stat -c %a "${marker}")"
         (( (8#${mode} & 022) == 0 )) || fail "disposable Linux marker must not be group/other-writable"
      fi

      kernel_major="$(uname -r | sed 's/[^0-9].*//')"
      [[ "${kernel_major}" =~ ^[0-9]+$ && "${kernel_major}" -ge 7 ]] || fail "Prodigy test clusters require Linux 7.0 or newer"
      if [[ "${launcher_mode}" == check-boundary ]]; then
         [[ "${EUID}" -eq 0 ]] || fail "building app artifacts requires root inside the approved Linux guest"
         exit 0
      fi
      if [[ "${launcher_mode}" == evaluation-* ]]; then
         exec python3 "${evaluation_bundle}/tools/evaluation/session.py" "${evaluation_bundle}" "${evaluation_action}"
      fi
      exec "${harness}" "$@"
      ;;
   *)
      fail "Prodigy test clusters require Linux, using Apple Containers when launched from macOS"
      ;;
esac
