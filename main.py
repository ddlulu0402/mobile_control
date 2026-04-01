# from hypium import UiDriver, BY
#
# driver = UiDriver.connect()
#
# # 加上 timeout 参数（单位：秒）
# # components = driver.find_components(BY.type("Text"), timeout=5)
# # for comp in components:
# #     text = comp.getText()
# #     if text:
# #         print(repr(text))
# comps = driver.find_all_components(BY.clickable(True))
# for c in comps:
#     print(repr(c.getText()), repr(c.getDescription()))
# driver.close()
#

# from hypium import UiDriver, BY
#
# driver = UiDriver.connect()
#
# # 改成扫描所有 Text 控件，不限制 clickable
# comps = driver.find_all_components(BY.type("Text"))
# for i, c in enumerate(comps):
#     t = c.getText()
#     if t and t.strip():
#         print(f"[{i}] {repr(t)}")
#
# driver.close()


# from hypium import UiDriver, BY
# import time
#
# driver = UiDriver.connect()
#
# driver.touch(BY.key("streamTextCard.build.square.button"))
# time.sleep(1)
#
# driver.close()

# from hypium import UiDriver, BY
# from hypium.model import KeyCode
# import time
#
# driver = UiDriver.connect()
#
# # 1. 点复制按钮
# driver.touch(BY.key("streamTextCard.build.square.button"))
# time.sleep(0.5)
#
# # 2. 点输入框
# driver.touch(BY.key("id_text_input"))
# time.sleep(0.3)
#
# # 3. 粘贴
# driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
# time.sleep(0.3)
#
# # 4. 读输入框
# comp = driver.find_component(BY.key("id_text_input"))
# text = comp.getText()
# print("内容：", repr(text))
# print("长度：", len(text) if text else 0)
#
# # 5. 清空
# comp.clearText()
#
# driver.close()


# from hypium import UiDriver, BY
#
# driver = UiDriver.connect()
#
# comps = driver.find_all_components(BY.clickable(True))
# for i, c in enumerate(comps):
#     print(f"[{i}] text={repr(c.getText())} | key={repr(c.getKey())} | type={repr(c.getType())}")
#
# driver.close()

# from hypium import UiDriver, BY
# from hypium.model import KeyCode
# import time
#
# driver = UiDriver.connect()
#
# # 1. 有↓就点，滚到底让复制按钮出现
# arrow = driver.find_component(BY.key("click_to_bottom.button"))
# if arrow:
#     arrow.click()
#     time.sleep(0.5)
#
# # 2. 点复制按钮
# driver.touch(BY.key("streamTextCard.build.square.button"))
# time.sleep(0.5)
#
# # 3. 粘贴到输入框读取
# driver.touch(BY.key("id_text_input"))
# time.sleep(0.3)
# driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
# time.sleep(0.3)
#
# comp = driver.find_component(BY.key("id_text_input"))
# text = comp.getText()
# print("长度：", len(text) if text else 0)
# print("内容：", repr(text))
#
# # 4. 全选删除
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
# # ── 1. 发送消息 ──────────────────────────
# msg = "介绍一下北京的旅游景点，历史，文化等"
#
# driver.touch(BY.key("id_text_input"))
# time.sleep(0.3)
# driver.input_text(BY.key("id_text_input"), msg)
# time.sleep(0.3)
# driver.shell("uitest uiInput keyEvent 2054")  # 回车发送
# time.sleep(0.5)
#
# # ── 2. 等待回复完成（复制按钮出现） ──────
# print("等待回复完成...")
# timeout = 300
# start = time.time()
#
# while time.time() - start < timeout:
#     comp = driver.find_component(BY.key("streamTextCard.build.square.button"))
#     if comp:
#         print("回复完成！")
#         break
#     time.sleep(1)
# else:
#     print("等待超时")
#     driver.close()
#     exit()
#
# # ── 3. 滚到底（如果有↓按钮） ─────────────
# arrow = driver.find_component(BY.key("click_to_bottom.button"))
# if arrow:
#     arrow.click()
#     time.sleep(0.5)
#
# # ── 4. 点复制按钮 ─────────────────────────
# driver.touch(BY.key("streamTextCard.build.square.button"))
# time.sleep(0.5)
#
# # ── 5. 粘贴到输入框读取 ───────────────────
# driver.touch(BY.key("id_text_input"))
# time.sleep(0.3)
# driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
# time.sleep(0.3)
#
# comp = driver.find_component(BY.key("id_text_input"))
# text = comp.getText()
# print("回复内容：", repr(text))
#
# # ── 6. 清空输入框 ─────────────────────────
# driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.A)
# time.sleep(0.1)
# driver.shell("uitest uiInput keyEvent 2055")
# time.sleep(0.3)
#
# driver.close()


from hypium import UiDriver, BY
from hypium.model import KeyCode
import time

driver = UiDriver.connect()

# ── 1. 发送消息 ──────────────────────────
msg = "给出西藏7日游的攻略，去哪玩，住哪里，吃什么，花多少钱，我和女朋友一起。两个女朋友，还得避免她俩吃醋。"
driver.touch(BY.key("id_text_input"))
time.sleep(0.3)
driver.input_text(BY.key("id_text_input"), msg)
time.sleep(0.3)
driver.shell("uitest uiInput keyEvent 2054")

# ── 2. 等待回复开始（等旧的复制按钮消失）──
print("等待回复开始...")
time.sleep(2)

# ── 3. 循环等待回复完成 ───────────────────
print("等待回复完成...")
timeout = 300
start = time.time()

while time.time() - start < timeout:
    try:
        # 先扫复制按钮
        copy_btn = driver.find_component(BY.key("streamTextCard.build.square.button"))
        if copy_btn:
            print("发现复制按钮，回复完成！")
            break

        # 没有复制按钮，扫↓箭头
        arrow = driver.find_component(BY.key("click_to_bottom.button"))
        if arrow:
            print("发现↓箭头，点击滚到底...")
            arrow.click()
            time.sleep(0.5)

    except Exception:
        pass

    time.sleep(1)

else:
    print("等待超时")
    driver.close()
    exit()

# ── 4. 点复制按钮 ─────────────────────────
driver.touch(BY.key("streamTextCard.build.square.button"))
time.sleep(0.5)

# ── 5. 粘贴到输入框读取 ───────────────────
driver.touch(BY.key("id_text_input"))
time.sleep(0.3)
driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
time.sleep(0.3)

comp = driver.find_component(BY.key("id_text_input"))
text = comp.getText()
print("回复内容：", repr(text))

# ── 6. 清空输入框 ─────────────────────────
driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.A)
time.sleep(0.1)
driver.shell("uitest uiInput keyEvent 2055")
time.sleep(0.3)

driver.close()
