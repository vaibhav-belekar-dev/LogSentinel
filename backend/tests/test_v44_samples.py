from pathlib import Path

def test_linux_attack_sample_pack() -> None:
    txt = Path("samples/attack_linux_ssh_privesc.log").read_text(encoding="utf-8")
    assert "Failed password" in txt and "/etc/shadow" in txt and "198.51.100.42" in txt

def test_windows_attack_sample_pack() -> None:
    txt = Path("samples/attack_windows_kerb_ps.log").read_text(encoding="utf-8")
    assert "EventID=4625" in txt and "powershell.exe" in txt and "198.51.100.42" in txt
