# Changelog

## [0.2.5](https://github.com/giraffesyo/understudy/compare/v0.2.4...v0.2.5) (2026-12-17)


### Bug Fixes

* **deps:** update all dependencies ([#35](https://github.com/giraffesyo/understudy/issues/35)) ([077fa0e](https://github.com/giraffesyo/understudy/commit/077fa0e84d63c619b8c778648c25ea0791f0d6a6))

## [0.2.4](https://github.com/giraffesyo/understudy/compare/v0.2.3...v0.2.4) (2026-11-02)


### Bug Fixes

* **deps:** build with Go 1.27.3, which distrusts eMudhra's compromised intermediate CAs ([#20](https://github.com/giraffesyo/understudy/issues/20)) ([f809e55](https://github.com/giraffesyo/understudy/commit/f809e559e8788fa2ecac787c2ac21a57679c5ade))
* **deps:** update all dependencies ([#25](https://github.com/giraffesyo/understudy/issues/25)) ([6279c21](https://github.com/giraffesyo/understudy/commit/6279c21349705e96fd0075c1a2b7758e068180a0))

## [0.2.3](https://github.com/giraffesyo/understudy/compare/v0.2.2...v0.2.3) (2026-10-13)


### Bug Fixes

* **connection:** become to another user fails on hosts that mount the temp dirs noexec ([#14](https://github.com/giraffesyo/understudy/issues/14)) ([75d73b8](https://github.com/giraffesyo/understudy/commit/75d73b89397c1362e84f116c3a54e8bd0206aafd))
* under the free strategy, a host could show a result after another host's add_host ended the run ([#15](https://github.com/giraffesyo/understudy/issues/15)) ([e44dcec](https://github.com/giraffesyo/understudy/commit/e44dcec18700446804fa446a963b1e6ff53a2d00))

## [0.2.2](https://github.com/giraffesyo/understudy/compare/v0.2.1...v0.2.2) (2026-10-13)


### Bug Fixes

* **deps:** build with Go 1.27.2 for the standard library security fixes ([#11](https://github.com/giraffesyo/understudy/issues/11)) ([7264ca5](https://github.com/giraffesyo/understudy/commit/7264ca54888222adf8f968f645b1ec84e4f348f4))
* **modules:** script fails on hosts that mount /tmp noexec ([#13](https://github.com/giraffesyo/understudy/issues/13)) ([43999d9](https://github.com/giraffesyo/understudy/commit/43999d9bc93fd068f461e7b52477f584f3c70b61))

## [0.2.1](https://github.com/giraffesyo/understudy/compare/v0.2.0...v0.2.1) (2026-10-05)


### Bug Fixes

* **connection:** preserve immediate privilege escalation replies ([8dc414f](https://github.com/giraffesyo/understudy/commit/8dc414fdb8170e24dcaccd8008454b49329a6442))
* **modules:** resolve NSS users and groups without cgo ([5a3b59f](https://github.com/giraffesyo/understudy/commit/5a3b59f8bf50d85f75e489cf75942e36a82ba6ce))

## [0.2.0](https://github.com/giraffesyo/understudy/compare/v0.1.2...v0.2.0) (2026-10-02)


### Features

* **api:** RunFiles runs YAML playbooks in-process, configured like ansible-playbook ([6438226](https://github.com/giraffesyo/understudy/commit/64382261b290cdd53b69ae68cf958e3485ff52d6))

## [0.1.2](https://github.com/giraffesyo/understudy/compare/v0.1.1...v0.1.2) (2026-10-02)


### Bug Fixes

* **connection:** a sudo password prompt fails the task as "Missing sudo password" ([79b8baf](https://github.com/giraffesyo/understudy/commit/79b8baf07064ceb3d89a85adf844b405bb02d4e9))
* **modules:** a failed DNS lookup is EAI_NONAME when nsswitch asks files or myhostname after dns ([534924c](https://github.com/giraffesyo/understudy/commit/534924cc75503a35b18877c73cc785a2f4f73249))
* **modules:** a lame DNS referral fails getaddrinfo with EAI_AGAIN, as glibc reports it ([d798c0a](https://github.com/giraffesyo/understudy/commit/d798c0a774e3678c21babcc786c78672dd54f004))
* **modules:** know CPython 3.14.8's _ssl.c lines ([655eae2](https://github.com/giraffesyo/understudy/commit/655eae284dca086e0c2c974b1359f2f232707990))
* **modules:** mask credentials in URLs as ansible-core 2.21.4 does ([ac30231](https://github.com/giraffesyo/understudy/commit/ac30231876d96ce4c8070faef466079e05dbb769))
* **modules:** sys.version's branch follows the CPython version, not a "main" string in the binary ([06da2c0](https://github.com/giraffesyo/understudy/commit/06da2c0eb61f97b1a00f0577be748e556ca5d905))
* **modules:** tempfile rejects a prefix or suffix with a path separator ([410da4c](https://github.com/giraffesyo/understudy/commit/410da4ccbf4e478f61d6fba2d50ddf2199d1531b))
* **template:** password_hash through libxcrypt matches ansible-core on Linux ([d5f20c0](https://github.com/giraffesyo/understudy/commit/d5f20c0d980a010cb6036384479588d3e1e5473c))


### Documentation

* **readme:** what differs against ansible-core 2.21.3 ([dfeb3d8](https://github.com/giraffesyo/understudy/commit/dfeb3d8f6d90d5621bc76b0d842f2c88ffa6709e))
* verify examples use v0.1.1; image signatures need cosign 3 ([164be9d](https://github.com/giraffesyo/understudy/commit/164be9dc3bf97da3b70c681237b400022e8960b9))

## [0.1.1](https://github.com/giraffesyo/understudy/compare/v0.1.0...v0.1.1) (2026-10-02)


### Bug Fixes

* **facts:** concurrent fact updates no longer race on the cache ([b30b599](https://github.com/giraffesyo/understudy/commit/b30b5995fb95f4d55a2750f184f69523e4ce1b43))


### Build System

* **release:** GoReleaser builds the artifacts, packages and image ([0577a7c](https://github.com/giraffesyo/understudy/commit/0577a7c0161c19fe06d800873b6710a3ca822a9a))

## 0.1.0 (2026-10-01)


### Features

* **cli:** UNDERSTUDY_CPUPROFILE writes a CPU profile of the run ([6a9e304](https://github.com/giraffesyo/understudy/commit/6a9e3048bbf3db866c0f2faa276f0bb05dbf2cd7))


### Bug Fixes

* **deps:** bump golang.org/x/crypto to v0.56.0 ([91cae65](https://github.com/giraffesyo/understudy/commit/91cae657089f4d732163983aafaa65c7804536cf))


### Build System

* make sbom writes a CycloneDX SBOM per release tarball ([7e447ad](https://github.com/giraffesyo/understudy/commit/7e447adb004badddb784038e243d775e3ef6902b))
* **release:** cut releases with release-please on main ([cae251e](https://github.com/giraffesyo/understudy/commit/cae251efa4bdfc9a51670df7142c1aa711bbb87d))
