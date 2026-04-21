import os

import time

import subprocess

import shutil



# --- 1. 路径与配置 ---

VMX_PATH = "/home/ubuntu/vmware/Clone of Windows 11 x64/Clone of Windows 11 x64.vmx"

SNAPSHOT_NAME = "clean_snapshot" 



BASE_DIR = "/opt/ai-analysis-service"

QUARANTINE_DIR = f"{BASE_DIR}/quarantine"

USING_DIR = f"{BASE_DIR}/quarantine/using"

RESULT_DIR = f"{BASE_DIR}/results"



def vm_run(args):

    """封装 vmrun 命令"""

    cmd = ["vmrun", "-T", "ws"] + args

    return subprocess.run(cmd, capture_output=True, text=True)



def clear_using_dir():

    """彻底清空 using 文件夹"""

    print("[*] 正在清理 using 缓冲区...")

    if os.path.exists(USING_DIR):

        for filename in os.listdir(USING_DIR):

            file_path = os.path.join(USING_DIR, filename)

            try:

                if os.path.isfile(file_path) or os.path.islink(file_path):

                    os.unlink(file_path)

                elif os.path.isdir(file_path):

                    shutil.rmtree(file_path)

            except Exception as e:

                print(f"[-] 清理 {file_path} 失败: {e}")



def main():

    # 初始化目录

    for d in [QUARANTINE_DIR, USING_DIR, RESULT_DIR]:

        os.makedirs(d, exist_ok=True)



    print(f"[*] 自动化指挥官已上线！")

    print(f"[*] 监控目录: {QUARANTINE_DIR}")

    print(f"[*] 等待超时设置: 360秒")



    while True:

        # 获取待测样本

        all_files = os.listdir(QUARANTINE_DIR)

        samples = [f for f in all_files if os.path.isfile(os.path.join(QUARANTINE_DIR, f)) and f.lower().endswith('.exe')]

        

        if not samples:

            time.sleep(5)

            continue



        for sample in samples:

            sample_path = os.path.join(QUARANTINE_DIR, sample)

            report_path = os.path.join(RESULT_DIR, f"{sample}_report.txt")

            

            if os.path.exists(report_path):

                continue



            print(f"\n[!] >>> 启动分析任务: {sample} <<<")



            # 1. 恢复快照

            print(f"[*] 正在回滚至快照 [{SNAPSHOT_NAME}]...")

            res = vm_run(["revertToSnapshot", VMX_PATH, SNAPSHOT_NAME])

            if res.returncode != 0:

                print(f"[-] 回滚失败: {res.stderr}")

                continue



            # 2. 清理缓冲区并投毒

            clear_using_dir()

            print(f"[*] 投放样本至缓冲区...")

            shutil.copy2(sample_path, os.path.join(USING_DIR, sample))



            # 3. 启动虚拟机

            print("[*] 电源开启，等待 Win11 自启动...")

            vm_run(["start", VMX_PATH])



            # 4. 等待回传报告 (360秒)

            print(f"[*] 轮询报告生成 (最大等待 360s)")

            found = False

            start_wait = time.time()

            while time.time() - start_wait < 360:

                if os.path.exists(report_path):

                    found = True

                    break

                time.sleep(10)

            

            if found:

                print(f"[+] 任务成功！报告: {report_path}")

            else:

                print(f"[-] 错误: 任务超时。")



            # 5. 任务结束：强行关机并再次清理

            print("[*] 正在强制关闭虚拟机并清理环境...")

            vm_run(["stop", VMX_PATH, "hard"])

            clear_using_dir()

            

            print(f"[#] 样本 {sample} 处理结束。")

            print("-" * 45)



if __name__ == "__main__":

    main()
