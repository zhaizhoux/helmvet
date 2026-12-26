# helmvet

零依赖离线 **Helm Chart**（`Chart.yaml`、`values.yaml`、`templates/*.yaml`、`.helmignore`）安全、模板注入与供应链审计 CLI，无需安装 `helm` 或连接 Kubernetes 集群，原生支持 Table、JSON 与 SARIF 2.1.0 输出。

[English](README.md)

## 核心特性

- **零外部依赖**：纯 Go 1.22+ 单二进制，CI 毫秒级离线扫描。
- **14 条安全与可靠性规则（`HV001`–`HV014`）**：覆盖 `values.yaml` 硬编码密钥、特权/宿主机命名空间容器、UID 0 与危险 Capabilities、`:latest` 镜像标签、未加 `| quote` 的 `{{ .Values.* }}` YAML 注入、未锁定版本/`http://` 依赖、缺 `securityContext`、通配 RBAC、缺 `resources.limits`、废弃 K8s API、缺探针、缺 `.helmignore` 与非 SemVer 版本号。
- **CI 原生集成**：支持 `# helmvet:ignore` 行内/文件级抑制、SARIF 2.1.0（含 CWE 标签）、`--fail-on`、`--ignore`、`--demo` 与标准输入 `-`。

## 安装与快速体验

```bash
go install github.com/zhaizhoux/helmvet/cmd/helmvet@latest
helmvet --demo
```

## 开源协议

MIT
