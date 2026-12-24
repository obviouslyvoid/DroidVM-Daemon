"""Run with the path to droidvm_config_probe. Does not start a guest."""
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def case(gpu, fb, rotate, battery):
    devices = []
    if rotate:
        devices.append({"type": "SCREEN_ROTATION"})
    if battery:
        devices.extend([{"type": "GOLDFISH_BATTERY"}] * 2)
    config = dict(name="Display test", id="12345678-1234-4234-9234-123456789abc",
                  hypervisor="GUNYAH", peripherals=devices, gpu_vram_mb=3072,
                  screens={"gpu-0": dict(enabled=gpu, width=1920, height=1080),
                           "simplefb": dict(enabled=fb, width=1280, height=720)})
    return dict(op="crosvm", name=str((gpu, fb, rotate, battery)), config=config,
                boot=dict(uefi=True, vars_enabled=False),
                host=dict(has_gunyah=True, data_dir="/data/data/cn.classfun.droidvm"), run={})


def main(probe):
    modes = list(itertools.product([False, True], repeat=4))
    cases = [case(*mode) for mode in modes]
    limits = [None, 0, 1, 1048576, 1048577]
    for mb in limits:
        request = case(True, False, False, False)
        request["config"]["gpu_vram_mb"] = mb
        cases.append(request)
    for hv, key in [("KVM", "has_kvm"), ("GENIEZONE", "has_gzvm"), ("GUNYAH", "has_gunyah")]:
        for enabled in [False, True]:
            request = case(True, False, not enabled, False)
            request["config"].update(hypervisor=hv, gpu_boot_bar=enabled)
            request["host"].update(has_gunyah=False)
            request["host"][key] = True
            cases.append(request)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "cases.json"
        path.write_text(json.dumps(cases))
        results = json.loads(subprocess.check_output([probe, str(path)]))
    assert len(results) == len(cases)
    for (gpu, fb, rotate, battery), row in zip(modes, results):
        args = row["argv"]
        assert args.count("--battery") == int(battery), row
        assert ("--no-usb" in args) == (not rotate), row
        assert ("DROIDVM_HID_SENSOR" in str(row["env"])) == rotate, row
        assert args.count("--simplefb") == int(fb or (gpu and rotate)), row
        assert any("gpu-boot-bar=true" in arg for arg in args) == (gpu and rotate), row
        assert any("vram-mb=3072" in arg for arg in args) == gpu, row
    for mb, row in zip(limits, results[len(modes):]):
        if mb in (0, 1048577):
            assert row["status"] == "error" and "invalid gpu_vram_mb" in row["message"], row
        else:
            assert any("vram-mb=" in arg for arg in row["argv"]) == (mb is not None), row
    for request, row in zip(cases[-6:], results[-6:]):
        config = request["config"]
        expected = config["hypervisor"] == "GUNYAH" and config["gpu_boot_bar"]
        assert "argv" in row and ("gpu-boot-bar=true" in str(row["argv"])) == expected, row
    print(f"Passed {len(cases)} guest device configurations")


if __name__ == "__main__":
    main(sys.argv[1])
