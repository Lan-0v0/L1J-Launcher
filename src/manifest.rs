//! 更新清单与 Ed25519 验签
//!
//! 签名对象是 **manifest.json 的原始字节**，签名单独放 `manifest.sig`（128 个 hex 字符）。
//! 这样不需要任何"规范化 JSON"约定，Python 侧写出的字节是什么，就签什么。

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    /// 容器内条目名（如 boss1-h.html）
    pub name: String,
    /// 明文长度
    pub size: u64,
    /// 明文的 SHA-256（hex）
    pub sha256: String,
    /// 合并方式：None/"replace" = 覆盖已有条目；"add" = 新增条目（idx 加一条记录）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
}

impl Entry {
    pub fn is_add(&self) -> bool {
        self.op
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("add"))
            .unwrap_or(false)
    }
}

/// 普通文件（客户端目录内的任意文件，例如反外挂组件）
///
/// 与容器条目不同：`path` 是**相对客户端目录**的路径，正斜杠分隔。
/// 新增/覆盖不区分——本地没有就创建，有就替换（替换前自动备份）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

/// 文件通道：内容寻址下载（`files/<sha256>`）+ 显式删除列表
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Files {
    /// 下载子目录，缺省 "files/"。内容以 sha256 命名，与路径无关
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(default)]
    pub entries: Vec<FileEntry>,
    /// 要从客户端删除的相对路径
    #[serde(default)]
    pub deletes: Vec<String>,
}

impl Files {
    pub fn base_dir(&self) -> &str {
        match self.base.as_deref() {
            Some(b) if !b.is_empty() => b,
            _ => "files/",
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.deletes.is_empty()
    }
}

/// 一个明文 pak/idx 容器里要替换的条目
///
/// `name` 是容器内条目名（如 `3830.til`），`size` / `sha256` 都是明文。
/// 只允许替换已有条目：本地没有该条目时更新失败，不新增、不删除、不重排索引。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlainEntry {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// 明文容器（`Tile.pak` 这种索引不加密的包）
///
/// `pak` / `idx` 只允许容器文件名，不允许带目录。下载地址是
/// `{base}plain/{pak}/{url_encode(name)}`。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlainContainer {
    pub pak: String,
    pub idx: String,
    #[serde(default)]
    pub entries: Vec<PlainEntry>,
}

/// 登录器自身（可选段）
///
/// 只给 `size` / `sha256`，**不含文件名**：玩家会把 exe 改名，更新目标一律取
/// `current_exe()` 的文件名，避免去覆盖一个不存在的固定名字。
///
/// 是否更新**不看 version**（版本号靠人维护，早晚会忘），而是比 sha256。
/// version 只用于日志和界面提示。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Launcher {
    #[serde(default)]
    pub version: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Unsupported {
    #[serde(default)]
    pub added: Vec<String>,
    #[serde(default)]
    pub removed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    #[serde(default)]
    pub container: String,
    pub version: String,
    #[serde(default)]
    pub created: Option<String>,
    #[serde(default)]
    pub entries: Vec<Entry>,
    /// 文件通道（可缺省；老清单没有这一段，行为与以前完全一致）
    #[serde(default)]
    pub files: Option<Files>,
    /// 登录器自身（可缺省）
    ///
    /// 兼容性：老登录器的 `Manifest` 没有这个字段，serde 默认忽略未知字段，
    /// 所以新清单推下去不会让老客户端解析失败。
    #[serde(default)]
    pub launcher: Option<Launcher>,
    /// 明文容器通道（如 `Tile.pak` / `Tile.idx`）
    ///
    /// 与 `entries` 不同：这些容器的索引**不加密**，数据区也是明文。
    /// 老登录器没有这个字段，按未知字段忽略，不会因此整单失败。
    #[serde(default)]
    pub plain_containers: Vec<PlainContainer>,
    /// 要从 `Text.pak` 里**删除**的条目名
    ///
    /// 为什么不复用 `entries[].op:"delete"`：老登录器不认识这个 op，会走 replace
    /// 分支，去下载服务端根本不存在的 `text/<name>`，404 会让整单更新失败。
    /// 放在顶层新字段里，老登录器按未知字段忽略，完全无感 —— 这样新旧客户端
    /// 可以共用同一份清单。
    #[serde(default)]
    pub text_deletes: Vec<String>,
    #[serde(default)]
    pub unsupported: Option<Unsupported>,
}

impl Manifest {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(raw).map_err(|e| format!("manifest 解析失败: {}", e))
    }
}

pub fn parse_public_key(hex_str: &str) -> Result<VerifyingKey, String> {
    let bytes = hex_to_bytes(hex_str)?;
    if bytes.len() != 32 {
        return Err(format!("公钥长度应为 32 字节，实际 {}", bytes.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("公钥非法: {}", e))
}

/// 用公钥验证 `raw_manifest`（原始字节）上的签名
pub fn verify(raw_manifest: &[u8], sig_hex: &str, pk: &VerifyingKey) -> Result<(), String> {
    let sig_bytes = hex_to_bytes(sig_hex.trim())?;
    if sig_bytes.len() != 64 {
        return Err(format!("签名长度应为 64 字节，实际 {}", sig_bytes.len()));
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&sig_bytes);
    let signature = Signature::from_bytes(&arr);
    pk.verify(raw_manifest, &signature)
        .map_err(|_| "清单签名校验失败（可能被篡改）".to_string())
}

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("hex 长度必须为偶数".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).ok_or("hex 含非法字符")? as u8;
        let lo = (b[i + 1] as char).to_digit(16).ok_or("hex 含非法字符")? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn bytes_to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn keypair() -> (SigningKey, VerifyingKey) {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    #[test]
    fn verify_roundtrip() {
        let (sk, vk) = keypair();
        let raw = br#"{"schema":1,"version":"v1","entries":[]}"#;
        let sig = sk.sign(raw);
        assert!(verify(raw, &bytes_to_hex(&sig.to_bytes()), &vk).is_ok());
    }

    #[test]
    fn reject_tampered() {
        let (sk, vk) = keypair();
        let raw = br#"{"schema":1,"version":"v1","entries":[]}"#;
        let sig = sk.sign(raw);
        let mut bad = raw.to_vec();
        bad[10] ^= 0x01;
        assert!(verify(&bad, &bytes_to_hex(&sig.to_bytes()), &vk).is_err());
    }

    #[test]
    fn parse_manifest() {
        let raw = br#"{"schema":1,"container":"Text","version":"2026101901",
            "entries":[{"name":"a.html","size":5,"sha256":"aa"}]}"#;
        let m = Manifest::parse(raw).unwrap();
        assert_eq!(m.entries.len(), 1);
        assert_eq!(m.entries[0].name, "a.html");
    }
}
