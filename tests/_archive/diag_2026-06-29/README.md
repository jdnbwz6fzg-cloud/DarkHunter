# 归档: v1.4.0 scapy 融合 5 bug 调试临时 diag 脚本 (2026-06-29)

## 状态: SUPERSEDED (不要再用)

这 5 个脚本是 2026-06-29 修 v1.4.0 的 5 个隐蔽 bug 时的**临时调试工具**.
每个脚本里的 GUID / IP (`192.168.88.66` / `192.168.88.1` 等) 都跟当时用户的
VMnet8 网段硬绑定, 换机器跑不通用.

**取代它们的是** `tests/verify_scapy_fusion.py` 的 11/11 case, 跨环境可跑,
锁住所有相关回归:

| 旧 diag 脚本 | 调试什么 | 取代它的 verify case |
|--------------|---------|---------------------|
| `_diag_admin.py` | admin token elevation | CASE 9 `_is_admin() token elevation check` (跟 `whoami /groups` 对齐) |
| `_diag_npcap_send.py` | Npcap 真发包 | CASE 8 `_has_npcap() return shape` (bool 兼容) |
| `_diag_iface.py` | 列 NPF GUID 跟 IP 映射 | (运行时) `darkhunter recon scan-host -H 88.1 --probe arp -v` |
| `_diag_arp_manual.py` | 手动指定 conf.iface 验证 | CASE 3/4 ARP single / batch 88.66 |
| `_diag_autoselect.py` | scapy.route vs OS UDP connect | CASE 10/11 pick_iface_for_target auto-select + OS routing |

## 保留原因

- 排查同类问题 (admin 假阳 / Npcap bool/tuple / iface 选错 / 路由表不可信) 时,
  这些脚本的 docstring 含完整根因分析 + 调试路径, 比 verify 里的简短 case
  docstring 详细
- 当时调试 NPF GUID 跟 IP 映射关系 (用户 8+ 网卡场景) 的 `_diag_iface.py`
  是唯一能列 NPF <-> IP 完整映射的脚本, 跨机器查问题时还能复用思路
- 占空间小 (< 10KB 总), 归档不污染 tests/ 根目录

## 如果想删

```bash
rm -rf tests/_archive/diag_2026-06-29
```

verify_scapy_fusion.py 已完整覆盖, 不影响任何回归测试.
