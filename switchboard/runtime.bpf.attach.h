#pragma once

#include <prodigy/runtime.bpf.handoff.h>
#include <switchboard/switchboard.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <cerrno>
#include <unistd.h>

#include <functional>

// The kernel side of a live runtime BPF handoff. Each exchange names the
// program it replaces, so the kernel refuses it if anything else changed the
// hook first:
//   XDP            bpf_xdp_attach with old_prog_fd (XDP_FLAGS_REPLACE);
//   TCX            Switchboard::replaceTCXLinkCAS on the link that holds
//                  the predecessor (bpf_link_update, BPF_F_REPLACE);
//   netkit         bpf_prog_attach_opts with BPF_F_REPLACE and
//                  replace_prog_fd, an in-place mprog replacement.
// Programs are reopened by ID: the predecessor is held by its attachment and
// the successor by the handoff's pin, so both exist for the whole operation.
class SwitchboardRuntimeBPFKernelBackend {
public:

  std::function<bool(const ProdigyRuntimeBPFHandoffJournal&, String&)> persistJournal;

  static enum bpf_attach_type attachType(ProdigyRuntimeBPFAttachKind kind)
  {
    switch (kind)
    {
      case ProdigyRuntimeBPFAttachKind::tcxIngress: return BPF_TCX_INGRESS;
      case ProdigyRuntimeBPFAttachKind::tcxEgress: return BPF_TCX_EGRESS;
      case ProdigyRuntimeBPFAttachKind::netkitPrimary: return BPF_NETKIT_PRIMARY;
      case ProdigyRuntimeBPFAttachKind::netkitPeer: return BPF_NETKIT_PEER;
      case ProdigyRuntimeBPFAttachKind::xdp: break;
    }
    return BPF_XDP;
  }

  // The XDP program attached in whichever mode holds it.
  static uint32_t xdpProgramID(uint32_t ifindex)
  {
    struct bpf_xdp_query_opts query = {};
    query.sz = sizeof(query);
    if (bpf_xdp_query(int(ifindex), 0, &query) != 0) return errno == ENODEV ? 0 : ProdigyRuntimeBPFHookUnreadable;
    if (unsigned(!!query.drv_prog_id) + unsigned(!!query.skb_prog_id) + unsigned(!!query.hw_prog_id) > 1)
      return ProdigyRuntimeBPFHookUnreadable;
    if (query.drv_prog_id) return query.drv_prog_id;
    if (query.skb_prog_id) return query.skb_prog_id;
    return query.hw_prog_id;
  }

  // The programs attached at an mprog hook (TCX or netkit) with their links.
  static bool queryHook(uint32_t ifindex, enum bpf_attach_type type, uint32_t (&programs)[64], uint32_t (&links)[64], uint32_t& count)
  {
    struct bpf_prog_query_opts query = {};
    query.sz = sizeof(query);
    query.prog_ids = programs;
    query.link_ids = links;
    query.count = 64;
    if (bpf_prog_query_opts(int(ifindex), type, &query) != 0) return false;
    count = query.count;
    return true;
  }

  // Recovery must prove the same exclusive ownership as preparation.
  // Only ENODEV on a container hook can retire a departed device.
  uint32_t attached(const ProdigyRuntimeBPFHandoffHook& hook)
  {
    if (hook.kind == ProdigyRuntimeBPFAttachKind::xdp) return xdpProgramID(hook.ifindex);
    uint32_t programs[64] = {}, links[64] = {}, count = 0;
    if (!queryHook(hook.ifindex, attachType(hook.kind), programs, links, count)) return errno == ENODEV ? 0 : ProdigyRuntimeBPFHookUnreadable;
    const bool tcx = hook.kind == ProdigyRuntimeBPFAttachKind::tcxIngress || hook.kind == ProdigyRuntimeBPFAttachKind::tcxEgress;
    if (count != 1 || !programs[0] || bool(links[0]) != tcx) return ProdigyRuntimeBPFHookUnreadable;
    return programs[0];
  }

  bool exchange(const ProdigyRuntimeBPFHandoffHook& hook, uint32_t expected, uint32_t replacement)
  {
    const int expectedFD = bpf_prog_get_fd_by_id(expected);
    const int replacementFD = bpf_prog_get_fd_by_id(replacement);
    bool exchanged = false;
    if (expectedFD >= 0 && replacementFD >= 0)
    {
      if (hook.kind == ProdigyRuntimeBPFAttachKind::xdp)
      {
        struct bpf_xdp_attach_opts options = {};
        options.sz = sizeof(options);
        options.old_prog_fd = expectedFD;
        const uint32_t mode = xdpModeOf(hook.ifindex, expected);
        exchanged = mode != 0 && bpf_xdp_attach(int(hook.ifindex), replacementFD, mode | XDP_FLAGS_REPLACE, &options) == 0;
      }
      else if (hook.kind == ProdigyRuntimeBPFAttachKind::tcxIngress || hook.kind == ProdigyRuntimeBPFAttachKind::tcxEgress)
      {
        uint32_t programs[64] = {}, links[64] = {}, count = 0;
        if (queryHook(hook.ifindex, attachType(hook.kind), programs, links, count) && count == 1)
        {
          for (uint32_t index = 0; index < count && !exchanged; ++index)
          {
            if (programs[index] != expected || links[index] == 0) continue;
            const int linkFD = bpf_link_get_fd_by_id(links[index]);
            exchanged = linkFD >= 0 && Switchboard::replaceTCXLinkCAS(linkFD, hook.ifindex, attachType(hook.kind),
                                                                      expectedFD, expected, replacementFD, replacement);
            if (linkFD >= 0) (void)::close(linkFD);
          }
        }
      }
      else
      {
        struct bpf_prog_attach_opts options = {};
        options.sz = sizeof(options);
        options.flags = BPF_F_REPLACE;
        options.replace_prog_fd = expectedFD;
        exchanged = bpf_prog_attach_opts(replacementFD, int(hook.ifindex), attachType(hook.kind), &options) == 0;
      }
    }
    if (expectedFD >= 0) (void)::close(expectedFD);
    if (replacementFD >= 0) (void)::close(replacementFD);
    return exchanged;
  }

  bool persist(const ProdigyRuntimeBPFHandoffJournal& journal, String& failure)
  {
    if (!persistJournal)
    {
      failure.assign("runtime BPF handoff journal has no owner"_ctv);
      return false;
    }
    return persistJournal(journal, failure);
  }

private:

  static uint32_t xdpModeOf(uint32_t ifindex, uint32_t programID)
  {
    struct bpf_xdp_query_opts query = {};
    query.sz = sizeof(query);
    if (bpf_xdp_query(int(ifindex), 0, &query) != 0) return 0;
    if (query.drv_prog_id == programID) return XDP_FLAGS_DRV_MODE;
    if (query.skb_prog_id == programID) return XDP_FLAGS_SKB_MODE;
    if (query.hw_prog_id == programID) return XDP_FLAGS_HW_MODE;
    return 0;
  }
};
