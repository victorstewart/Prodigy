// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <prodigy/neuron/containers.h>
#include <prodigy/runtime.bpf.delta.h>
#include <switchboard/runtime.bpf.attach.h>

#include <array>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

// Borrowed on the Neuron Ring only until exec or rollback. A single program
// can appear at several interfaces. Conversely the egress ELF contains two
// different programs, each with its own predecessor and map set.
struct SwitchboardRuntimeBPFHook {
  ProdigyRuntimeBPFHandoffHook hook;
  const char *programName = nullptr;
  BPFProgram *owner = nullptr;
};

struct SwitchboardRuntimeBPFInventory {
  using Kind = ProdigyRuntimeBPFAttachKind;
  using Kernel = SwitchboardRuntimeBPFKernelBackend;

  std::array<bool, ProdigyRuntimeBPFHandoffMaximumObjects> changed = {};
  std::vector<SwitchboardRuntimeBPFHook> hooks;
  std::string& failure;

  // The program must be the one this runtime owns, on the exact device
  // and hook it owns. Don't infer ownership from a matching kernel name.
  bool add(uint8_t object, Kind kind, uint32_t ifindex, uint128_t uuid,
           BPFProgram *owner, const char *name, int linkFD = -1, bool additional = false)
  {
    if (!changed[object]) return true;
    auto reject = [&](const char *reason) {
      failure = std::string(name) + " on ifindex " + std::to_string(ifindex) + ": " + reason;
      return false;
    };
    bpf_prog_info info = {};
    __u32 bytes = sizeof(info);
    if (!ifindex || !owner || owner->prog_fd < 0 ||
        bpf_prog_get_info_by_fd(owner->prog_fd, &info, &bytes) != 0 || !info.id ||
        std::strncmp(reinterpret_cast<const char *>(info.name), name, BPF_OBJ_NAME_LEN) != 0)
      return reject("runtime program identity unavailable");
    ProdigyRuntimeBPFHandoffHook hook = {};
    hook.object = object;
    hook.kind = kind;
    hook.ifindex = ifindex;
    hook.containerUUID = uuid;
    hook.predecessorProgramID = info.id;
    if (!prodigyRuntimeBPFHookMatchesObject(hook)) return reject("invalid runtime hook");
    if (kind == Kind::xdp)
    {
      if (Kernel::xdpProgramID(ifindex) != info.id) return reject("XDP ownership changed");
    }
    else
    {
      uint32_t programs[64] = {}, links[64] = {}, count = 0;
      const auto type = Kernel::attachType(kind);
      if (!Kernel::queryHook(ifindex, type, programs, links, count) || count != 1 || programs[0] != info.id)
        return reject("missing, foreign or ambiguous attachment");
      if (kind == Kind::tcxIngress || kind == Kind::tcxEgress)
      {
        uint32_t linkID = 0;
        if (!links[0] || (linkFD >= 0 && (!Switchboard::tcxLinkMatches(linkFD, ifindex, type, info.id, &linkID) ||
                                         linkID != links[0])))
          return reject("TCX link identity changed");
        // Program pins alone cannot keep a TCX attachment alive across exec.
        String path;
        if (uuid) switchboardContainerLinkIngressPinPath(path, ifindex);
        else if (additional) path = Switchboard::additionalIngressLinkPin(ifindex);
        else switchboardHostTCXRetentionPath(path, "/sys/fs/bpf"_ctv, ifindex,
                 kind == Kind::tcxIngress ? SwitchboardHostTCXDirection::ingress : SwitchboardHostTCXDirection::egress);
        const int pinned = bpf_obj_get(path.c_str());
        const bool retained = Switchboard::tcxLinkMatches(pinned, ifindex, type, info.id, &linkID) && linkID == links[0];
        if (pinned >= 0) ::close(pinned);
        if (!retained) return reject("TCX attachment lacks its exact retention pin");
      }
      else if (links[0]) return reject("expected a direct netkit attachment");
    }
    if (hooks.size() >= ProdigyRuntimeBPFHandoffMaximumHooks) return reject("too many retained hooks");
    hooks.push_back({hook, name, owner});
    return true;
  }

  bool host(Switchboard& board)
  {
    const uint32_t primary = board.eth.ifidx;
    if (changed[0] && !board.bpf_router && (!primary || Kernel::xdpProgramID(primary) != 0))
    {
      failure = "cannot establish runtime ownership of the primary XDP attachment";
      return false;
    }
    if (board.bpf_router && !add(0, Kind::xdp, primary, 0, board.bpf_router, "bal_ingress")) return false;
    uint8_t ingress = 1;
    if (const char *path = std::getenv("PRODIGY_HOST_INGRESS_EBPF"); path && *path)
    {
      const char *slash = std::strrchr(path, '/');
      const char *file = slash ? slash + 1 : path;
      if (!std::strcmp(file, prodigyRetainedRuntimeObjects[7])) ingress = 7;
      else if ((changed[1] || changed[7]) && std::strcmp(file, prodigyRetainedRuntimeObjects[1]))
      {
        failure = "unknown host ingress runtime object";
        return false;
      }
    }
    if (!add(ingress, Kind::tcxIngress, primary, 0, board.host_ingress, "host_ingress") ||
        !add(2, Kind::tcxEgress, primary, 0, board.host_egress, "host_egress")) return false;

    if (board.privateOverlayEth)
    {
      const auto index = board.privateOverlayIfidx;
      if (index != board.privateOverlayEth->ifidx ||
          (changed[ingress] && (board.privateOverlayIngressTCXLink < 0 ||
            board.privateOverlayIngressProgramID != Switchboard::kernelProgramID(board.host_ingress))) ||
          (changed[2] && (board.privateOverlayEgressTCXLink < 0 ||
            board.privateOverlayEgressProgramID != Switchboard::kernelProgramID(board.host_egress))))
      {
        failure = "private overlay runtime owner changed";
        return false;
      }
      if (!add(ingress, Kind::tcxIngress, index, 0, board.host_ingress, "host_ingress", board.privateOverlayIngressTCXLink) ||
          !add(2, Kind::tcxEgress, index, 0, board.host_egress, "host_egress", board.privateOverlayEgressTCXLink)) return false;
    }
    if (board.additionalIngressEth)
    {
      const auto index = board.additionalIngressIfidx;
      if (index != board.additionalIngressEth->ifidx ||
          (changed[0] && (!board.additionalIngressXDPAttached ||
            board.additionalIngressXDPProgramID != Switchboard::kernelProgramID(board.bpf_router))) ||
          (changed[ingress] && (board.additionalIngressTCXLink < 0 ||
            board.additionalIngressTCXProgramID != Switchboard::kernelProgramID(board.host_ingress))))
      {
        failure = "additional ingress runtime owner changed";
        return false;
      }
      if (!add(0, Kind::xdp, index, 0, board.bpf_router, "bal_ingress") ||
          !add(ingress, Kind::tcxIngress, index, 0, board.host_ingress, "host_ingress", board.additionalIngressTCXLink, true))
        return false;
    }
    return true;
  }

  // setupNetworking and finishNetworkRestore reopen TCX and netkit owners.
  // Reopen the exact installed XDP program here before normal boundary setup
  // can load another balancer. Secondary ingress shares this primary owner.
  static bool adopt(Switchboard& board, const ProdigyRuntimeBPFHandoffJournal& journal,
                    bool successor, std::string& failure)
  {
    uint32_t expected = 0, mode = 0;
    for (const auto& hook : journal.hooks)
    {
      if (hook.kind != Kind::xdp) continue;
      const uint32_t id = successor ? hook.successorProgramID : hook.predecessorProgramID;
      if (!id || (expected && id != expected) || Kernel::xdpProgramID(hook.ifindex) != id)
      {
        failure = "retained XDP attachment differs from the selected runtime generation";
        return false;
      }
      expected = id;
      if (hook.ifindex == board.eth.ifidx)
      {
        if (board.attachedPrimaryBalancerID(XDP_FLAGS_DRV_MODE) == id) mode = XDP_FLAGS_DRV_MODE;
        else if (board.attachedPrimaryBalancerID(XDP_FLAGS_SKB_MODE) == id) mode = XDP_FLAGS_SKB_MODE;
      }
    }
    if (!expected) return true;
    String path;
    if (!mode || !prodigyResolveCurrentInstallRoot(path))
    {
      failure = "cannot resolve retained primary XDP interface or installed bundle";
      return false;
    }
    path.append("/balancer.ebpf.o"_ctv);
    auto live = std::make_unique<BPFProgram>();
    if (!live->loadPreattached(BPF_XDP, board.eth.ifidx, expected, path) ||
        Switchboard::kernelProgramID(live.get()) != expected || board.attachedPrimaryBalancerID(mode) != expected)
    {
      failure = "cannot adopt the selected primary XDP program";
      return false;
    }
    board.retainedPrimaryBalancerProgram = std::move(live);
    board.retainedPrimaryBalancerXDPFlags = mode;
    board.bpf_router = board.retainedPrimaryBalancerProgram.get();
    return true;
  }
};

template <class Containers>
inline bool switchboardInventoryRuntimeBPF(Switchboard& board, const Containers& containers,
                                          const std::vector<ProdigyRuntimeBPFObjectDelta>& deltas,
                                          std::vector<SwitchboardRuntimeBPFHook>& hooks, std::string& failure)
{
  using Kind = ProdigyRuntimeBPFAttachKind;
  hooks.clear();
  failure.clear();
  SwitchboardRuntimeBPFInventory inventory = {{}, {}, failure};
  for (const auto& delta : deltas)
    for (size_t i = 0; i < inventory.changed.size(); ++i)
      if (delta.object == prodigyRetainedRuntimeObjects[i]) inventory.changed[i] = true;
  if (!inventory.host(board)) return false;
  if ((inventory.changed[3] || inventory.changed[4] || inventory.changed[5] || inventory.changed[6]) &&
      !ContainerManager::heldInPlaceRecoveries.empty())
  {
    failure = "cannot inventory container hooks while in-place recovery is unresolved";
    return false;
  }
  for (const auto& [uuid, container] : containers)
  {
    if (!container || container->plan.useHostNetworkNamespace) continue;
    const bool declared = container->plan.networkAccess == ContainerNetworkAccess::declaredOnly;
    const uint8_t ingress = declared ? 4 : 3, egress = declared ? 6 : 5;
    if (!inventory.changed[ingress] && !inventory.changed[egress]) continue;
    const uint32_t index = container->netdevs.host.ifidx;
    if (!index && !container->primary_program && !container->peer_program && !container->netkit_ingress_program) continue;
    if (!uuid || uuid != container->plan.uuid)
    {
      failure = "retained container runtime identity changed";
      return false;
    }
    if (!inventory.add(ingress, Kind::netkitPrimary, index, uuid, container->primary_program, "ct_ingress") ||
        !inventory.add(egress, Kind::netkitPeer, index, uuid, container->peer_program, "ct_egress") ||
        !inventory.add(egress, Kind::tcxIngress, index, uuid, container->netkit_ingress_program, "ct_link_ingress"))
      return false;
  }
  hooks = std::move(inventory.hooks);
  return true;
}

inline bool switchboardAdoptRuntimeBPF(Switchboard& board, const ProdigyRuntimeBPFHandoffJournal& journal,
                                       bool successor, std::string& failure)
{
  return SwitchboardRuntimeBPFInventory::adopt(board, journal, successor, failure);
}
