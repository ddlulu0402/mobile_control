# from hypium import UiDriver, BY
# from hypium.model import KeyCode
# import time
#
# driver = UiDriver.connect()
#
# # ── 1. 发送消息 ──────────────────────────
# msg = "给出西藏7日游的攻略，去哪玩，住哪里，吃什么，花多少钱，我和女朋友一起。两个女朋友，还得避免她俩吃醋。"
# driver.touch(BY.key("id_text_input"))
# time.sleep(0.3)
# driver.input_text(BY.key("id_text_input"), msg)
# time.sleep(0.3)
# driver.shell("uitest uiInput keyEvent 2054")
# time.sleep(2)
#
# # ── 2. 等待回复完成 ───────────────────────
# print("等待回复完成...")
# timeout = 300
# start = time.time()
#
# while time.time() - start < timeout:
#     try:
#         copy_btn = driver.find_component(BY.key("streamTextCard.build.square.button"))
#         if copy_btn:
#             print("发现复制按钮，回复完成！")
#             break
#         arrow = driver.find_component(BY.key("click_to_bottom.button"))
#         if arrow:
#             print("发现↓箭头，点击滚到底...")
#             arrow.click()
#             time.sleep(5)
#     except Exception:
#         pass
#     time.sleep(5)
# else:
#     print("超时")
#     driver.close()
#     exit()
#
# # ── 3. 点复制按钮 ─────────────────────────
# driver.touch(BY.key("streamTextCard.build.square.button"))
# time.sleep(0.5)
#
# # ── 4. 粘贴到输入框读取 ───────────────────
# driver.touch(BY.key("id_text_input"))
# time.sleep(0.3)
# driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
# time.sleep(0.3)
#
# comp = driver.find_component(BY.key("id_text_input"))
# text = comp.getText()
# print(f"读取长度：{len(text)} 字")
#
# # ── 5. 保存到本地文件 ─────────────────────
# with open("response.txt", "w", encoding="utf-8") as f:
#     f.write(text)
# print("已保存到 response.txt")
#
# # ── 6. 清空输入框 ─────────────────────────
# driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.A)
# time.sleep(0.1)
# driver.shell("uitest uiInput keyEvent 2055")
# time.sleep(0.3)
#
# driver.close()

# from hypium import UiDriver, BY
# from hypium.model import KeyCode
# import time
#
# driver = UiDriver.connect()
#
# # 打开备忘录新建笔记
# driver.start_app("com.huawei.hmos.notepad")
# time.sleep(2)
# driver.touch(BY.key("createNote"))
# time.sleep(1)
#
# # 粘贴
# driver.touch(BY.key("content_area_NoteEditorManager"))
# time.sleep(0.3)
# driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
# time.sleep(0.5)
#
# # 读取
# comp = driver.find_component(BY.key("content_area_NoteEditorManager"))
# text = comp.getText()
# print(f"读取长度：{len(text)} 字")
#
# with open("response.txt", "w", encoding="utf-8") as f:
#     f.write(text)
# print("已保存到 response.txt")
#
# # 退出不保存
# driver.touch(BY.key("quitEditor"))
# time.sleep(0.5)
# try:
#     driver.touch(BY.text("不保存"))
#     time.sleep(0.3)
# except Exception:
#     pass
#
# driver.close()
# from hypium import UiDriver, BY
# import time
#
# driver = UiDriver.connect()
#
# comps = driver.find_all_components(BY.type("ListItem"))
# # 点第三个（index=2）
# comps[3].click()
# time.sleep(1)
#
# bundle, page = driver.current_app()
# print(f"当前: {bundle}, {page}")
# driver.capture_screen("screen.jpeg", in_pc=True)
#
# driver.close()


# from hypium import UiDriver, BY
# from hypium.model import KeyCode
# import time
#
# driver = UiDriver.connect()
#
# # ── 1. 进入对话（0=小艺，1=小艺Claw）──────
# TARGET = 0  # 0=小艺, 1=小艾Claw
#
# driver.start_app("com.huawei.vassistant")
# time.sleep(2)
#
# items = driver.find_all_components(BY.type("ListItem"))
# items[2 + TARGET].click()
# time.sleep(1)
#
# # ── 2. 检查输入模式，如果是语音就切换 ───────
# text_input = driver.find_component(BY.key("id_text_input"))
# if not text_input:
#     print("语音模式，切换到文字...")
#     driver.touch(BY.key("float_bar.keyboard_button.icon24"))
#     time.sleep(0.5)
#
# # ── 3. 输入问题并发送 ─────────────────────
# msg = "用三句话介绍一下北京"
# driver.input_text(BY.key("id_text_input"), msg)
# time.sleep(0.3)
# driver.shell("uitest uiInput keyEvent 2054")
# time.sleep(2)
#
# # ── 4. 等待回复完成 ───────────────────────
# print("等待回复完成...")
# timeout = 120
# start = time.time()
#
# while time.time() - start < timeout:
#     try:
#         copy_btn = driver.find_component(BY.key("streamTextCard.build.square.button"))
#         if copy_btn:
#             print("回复完成！")
#             break
#         arrow = driver.find_component(BY.key("click_to_bottom.button"))
#         if arrow:
#             arrow.click()
#             time.sleep(0.5)
#     except Exception:
#         pass
#     time.sleep(1)
# else:
#     print("超时")
#     driver.close()
#     exit()
#
# # ── 5. 点复制按钮 ─────────────────────────
# driver.touch(BY.key("streamTextCard.build.square.button"))
# time.sleep(0.5)
#
# # ── 6. 打开备忘录读取完整内容 ──────────────
# driver.start_app("com.huawei.hmos.notepad")
# time.sleep(2)
# driver.touch(BY.key("createNote"))
# time.sleep(1)
# driver.touch(BY.key("content_area_NoteEditorManager"))
# time.sleep(0.3)
# driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
# time.sleep(0.5)
#
# comp = driver.find_component(BY.key("content_area_NoteEditorManager"))
# text = comp.getText()
# print(f"读取长度：{len(text)} 字")
#
# with open("response.txt", "w", encoding="utf-8") as f:
#     f.write(text)
# print("已保存到 response.txt")
#
# # ── 7. 退出备忘录不保存 ───────────────────
# driver.touch(BY.key("quitEditor"))
# time.sleep(0.5)
# try:
#     driver.touch(BY.text("不保存"))
#     time.sleep(0.3)
# except Exception:
#     pass
#
# # ── 8. 回到小艾对话页面 ───────────────────
# driver.start_app("com.huawei.hmos.vassistant")
# time.sleep(1)
#
# print("完成！")
# driver.close()

# from hypium import UiDriver, BY
# from hypium.model import KeyCode
#
# import time
#
# driver = UiDriver.connect()
#
# # ── 假设已经在小艾/小艾Claw对话页面 ────────
#
# # ── 1. 检查输入模式，语音就切换 ──────────
# text_input = driver.find_component(BY.key("id_text_input"))
# if not text_input:
#     print("语音模式，切换到文字...")
#     driver.touch(BY.key("float_bar.keyboard_button.icon24"))
#     time.sleep(0.5)
#
# # ── 2. 输入问题并发送 ─────────────────────
# msg = "用三句话介绍一下北京"
# driver.input_text(BY.key("id_text_input"), msg)
# time.sleep(0.3)
# driver.shell("uitest uiInput keyEvent 2054")
# time.sleep(2)
#
# # ── 3. 等待回复完成 ───────────────────────
# print("等待回复完成...")
# timeout = 120
# start = time.time()
#
# while time.time() - start < timeout:
#     try:
#         copy_btn = driver.find_component(BY.key("streamTextCard.build.square.button"))
#         if copy_btn:
#             print("回复完成！")
#             break
#         arrow = driver.find_component(BY.key("click_to_bottom.button"))
#         if arrow:
#             arrow.click()
#             time.sleep(0.5)
#     except Exception:
#         pass
#     time.sleep(1)
# else:
#     print("超时")
#     driver.close()
#     exit()
#
# # ── 4. 点复制按钮 ─────────────────────────
# driver.touch(BY.key("streamTextCard.build.square.button"))
# time.sleep(0.5)
#
# # ── 5. 打开备忘录读取完整内容 ──────────────
# driver.start_app("com.huawei.hmos.notepad")
# time.sleep(2)
# driver.touch(BY.key("createNote"))
# time.sleep(1)
# driver.touch(BY.key("content_area_NoteEditorManager"))
# time.sleep(0.3)
# driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
# time.sleep(0.5)
#
# comp = driver.find_component(BY.key("content_area_NoteEditorManager"))
# text = comp.getText()
# print(f"读取长度：{len(text)} 字")
#
# with open("response.txt", "w", encoding="utf-8") as f:
#     f.write(text)
# print("已保存到 response.txt")
#
# # ── 6. 退出备忘录不保存 ───────────────────
# driver.touch(BY.key("quitEditor"))
# time.sleep(0.5)
# try:
#     driver.touch(BY.text("不保存"))
#     time.sleep(0.3)
# except Exception:
#     pass
# driver.start_app("com.huawei.hmos.vassistant")
# driver.close()

from hypium import UiDriver, BY
from hypium.action.app.launcher import Launcher
from hypium.model import KeyCode
import time

TARGET = "小艺"  # 或 "小艺Claw"

driver = UiDriver.connect()

# ── 1. 从桌面启动小艾 ─────────────────────
driver.stop_app("com.huawei.hmos.vassistant")
time.sleep(2)
Launcher.start_app(driver, "小艺")
time.sleep(2)

# ── 2. 点击对话列表里的目标智能体 ──────────
items = driver.find_all_components(BY.type("ListItem"))
if TARGET == "小艺":
    items[2].click()
else:
    items[3].click()
time.sleep(1)

# ── 3. 检查输入模式，语音就切换 ──────────
text_input = driver.find_component(BY.key("id_text_input"))
if not text_input:
    print("语音模式，切换到文字...")
    driver.touch(BY.key("float_bar.keyboard_button.icon24"))
    time.sleep(0.5)

# ── 4. 输入问题并发送 ─────────────────────
msg = "给出西藏7日游的攻略，去哪玩，住哪里，吃什么，花多少钱，我和女朋友一起。两个女朋友，还得避免她俩吃醋。"
driver.input_text(BY.key("id_text_input"), msg)
time.sleep(0.3)
driver.shell("uitest uiInput keyEvent 2054")
time.sleep(2)

# ── 5. 等待回复完成 ───────────────────────
print("等待回复完成...")
timeout = 300
start = time.time()

while time.time() - start < timeout:
    try:
        copy_btn = driver.find_component(BY.key("streamTextCard.build.square.button"))
        if copy_btn:
            print("回复完成！")
            break
        arrow = driver.find_component(BY.key("click_to_bottom.button"))
        if arrow:
            arrow.click()
            time.sleep(0.5)
    except Exception:
        pass
    time.sleep(1)
else:
    print("超时")
    driver.close()
    exit()

# ── 6. 点复制按钮 ─────────────────────────
driver.touch(BY.key("streamTextCard.build.square.button"))
time.sleep(0.5)

# ── 7. 打开备忘录读取完整内容 ──────────────
driver.start_app("com.huawei.hmos.notepad")
time.sleep(2)
driver.touch(BY.key("createNote"))
time.sleep(1)
driver.touch(BY.key("content_area_NoteEditorManager"))
time.sleep(0.3)
driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
time.sleep(0.5)

comp = driver.find_component(BY.key("content_area_NoteEditorManager"))
text = comp.getText()
print(f"读取长度：{len(text)} 字")

with open("response.txt", "w", encoding="utf-8") as f:
    f.write(text)
print("已保存到 response.txt")

# ── 8. 退出备忘录不保存 ───────────────────
driver.touch(BY.key("quitEditor"))
time.sleep(0.5)
try:
    driver.touch(BY.text("不保存"))
    time.sleep(0.3)
except Exception:
    pass

# ── 9. 回到小艾对话页面 ───────────────────
Launcher.start_app(driver, "小艺")
time.sleep(2)
items = driver.find_all_components(BY.type("ListItem"))
if TARGET == "小艺":
    items[2].click()
else:
    items[3].click()
time.sleep(1)

print("完成，已回到对话页面！")
driver.close()