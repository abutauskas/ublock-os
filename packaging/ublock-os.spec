# uBlock OS - RPM spec. Build with packaging/linux/build-rpm.sh
Name:           ublock-os
Version:        1.0.0
Release:        1%{?dist}
Summary:        OS-wide ad and tracker blocker (a fork of UBlock Origin)
License:        GPL-3.0-or-later
URL:            https://github.com/abutauskas/ublock-os
Source0:        ublock-os-rust
Source1:        osblocker.py
Source2:        osblocker_gui.py
Source3:        com.github.abutauskas.ublockos.desktop
Source4:        com.github.abutauskas.ublockos.metainfo.xml
Source5:        logo.png
Source6:        ublock-os.service
Source7:        README.md
Source8:        LICENSE
BuildArch:      x86_64
Requires:       python3 python3-pyside6

%description
It's a fork of UBlock Origin, extended beyond the browser to the whole
operating system. A small local DNS sinkhole (plus hosts mode) built on
UBlock Origin's filter lists, for browsers and every other app.
Made with kindness, in the open. No account, no telemetry of its own.

%prep
# sources are staged next to this spec by build-rpm.sh

%build

%install
install -D -m0755 %{SOURCE0} %{buildroot}%{_bindir}/ublock-os-rust
install -D -m0644 %{SOURCE1} %{buildroot}%{_libdir}/ublock-os/osblocker.py
install -D -m0644 %{SOURCE2} %{buildroot}%{_libdir}/ublock-os/osblocker_gui.py
install -D -m0644 %{SOURCE3} %{buildroot}%{_datadir}/applications/com.github.abutauskas.ublockos.desktop
install -D -m0644 %{SOURCE4} %{buildroot}%{_datadir}/metainfo/com.github.abutauskas.ublockos.metainfo.xml
install -D -m0644 %{SOURCE5} %{buildroot}%{_datadir}/icons/hicolor/512x512/apps/com.github.abutauskas.ublockos.png
install -D -m0644 %{SOURCE6} %{buildroot}/usr/lib/systemd/system/ublock-os.service
install -D -m0644 %{SOURCE7} %{buildroot}%{_docdir}/ublock-os/README.md
install -D -m0644 %{SOURCE8} %{buildroot}%{_docdir}/ublock-os/copyright

%files
%{_bindir}/ublock-os-rust
%{_libdir}/ublock-os/osblocker.py
%{_libdir}/ublock-os/osblocker_gui.py
%{_datadir}/applications/com.github.abutauskas.ublockos.desktop
%{_datadir}/metainfo/com.github.abutauskas.ublockos.metainfo.xml
%{_datadir}/icons/hicolor/512x512/apps/com.github.abutauskas.ublockos.png
/usr/lib/systemd/system/ublock-os.service
%{_docdir}/ublock-os/README.md
%{_docdir}/ublock-os/copyright

%changelog
* Tue Dec 15 2026 uBlock OS contributors <aras.butauskas@gmail.com> - 1.0.0-1
- Initial RPM, made with kindness.
