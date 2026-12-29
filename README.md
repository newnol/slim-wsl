# Slim Core 0.1.0 preview — WSL2 amd64

[Tải Slim Core v0.1.0 và SHA256SUMS](https://github.com/newnol/slim-wsl/releases/tag/v0.1.0) · [Mã nguồn các gói Debian](DEBIAN-SOURCES.txt)

Bản Debian 13 tối giản độc lập, không phải bản phát hành chính thức của Debian. Không kèm Windows Terminal, font, shell tùy biến hay công cụ AI. WSL >= 2.4.4. Chép file .wsl và SHA256SUMS vào cùng một thư mục Windows. Mở PowerShell ở đó:

```powershell
Get-FileHash .\Slim-Core-0.1.0-amd64.wsl -Algorithm SHA256
# Đối chiếu với SHA256SUMS trước khi cài
wsl --install --from-file .\Slim-Core-0.1.0-amd64.wsl --name Slim-Core
```

Mở lại bằng `wsl -d Slim-Core`. Lần đầu nhập username chữ thường và mật khẩu Linux. Nếu đặt mật khẩu bị gián đoạn, mở lại. Sau khi cài chạy `sudo apt update && sudo apt upgrade`. APT không tự cài Recommends; dùng `--install-recommends` nếu cần. systemd, mountFsTab và appendWindowsPath tắt, automount và interop bật. Có thể gọi exe qua đường dẫn tuyệt đối. Các ổ Windows vẫn được mount; đây không phải sandbox.

## Build trên Debian 13 amd64 sạch

Cài `mmdebstrap`, `debian-archive-keyring`, `ca-certificates`, `python3` và `sudo`. Từ thư mục mã nguồn đã kiểm tra, chạy `sudo bash bootstrap.sh` rồi `python3 package.py`. Cần quyền root cho mmdebstrap, không cho package.py. Dùng kho Debian đang cập nhật nên không đảm bảo cùng hash giữa các lần build. Bản thử nghiệm này dùng mirror cục bộ từ chỉ mục Debian trixie và trixie-security, xác thực bằng APT. Xem dist/packages.txt để biết phiên bản. Chỉ chia sẻ nội dung dist/, không chia sẻ work/. Trước khi phân phối công khai, kiểm tra điều kiện giấy phép và cung cấp mã nguồn tương ứng của các gói theo yêu cầu; thông tin trong /usr/share/doc/*/copyright.

## Tham khảo
- https://learn.microsoft.com/windows/wsl/build-custom-distro
- https://salsa.debian.org/debian/WSL
- https://github.com/yuk7/wsldl
- https://manpages.debian.org/trixie/mmdebstrap/mmdebstrap.1.en.html
