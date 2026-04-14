#!/usr/bin/env python3
# coding: UTF-8
"""
device.py — 手机设备操控层

封装所有 Hypium UI 操作：App 导航、发消息、等回复、读回复、异常检测与恢复。
上层（tester.py / recovery.py）通过此类与手机交互，不直接调用 Hypium。
"""

import logging
import time

from hypium import UiDriver, BY
from hypium.action.app.launcher import Launcher
from hypium.model import KeyCode

logger = logging.getLogger(__name__)

# ── 智能体文本精确匹配配置 ─────────────────────────────
AGENT_TEXT = {
    "xiaoyi": "小艺",
    "xiaoyi_claw": "小艺Claw",
}

AGENT_INDEX_FALLBACK = {
    "xiaoyi": 2,
    "xiaoyi_claw": 3,
}

# ── 菜单相关常量 ───────────────────────────────────────
_MENU_BTN = (1134, 215)          # 右上角四个点按钮坐标
_MENU_SCROLL = "uitest uiInput swipe 628 2500 628 800 500"


class XiaoyiDevice:
    """
    封装所有手机操控操作。

    主要职责：
      - App 生命周期管理（启动、停止）
      - 智能体对话页面导航（文本匹配 + 索引降级）
      - 消息发送 / 回复等待 / 回复读取
      - 异常检测：识别"任务执行异常"状态
      - 恢复操作：重启 / 升级 / 重置 / 清除上下文 / 删除对话记录
    """

    def __init__(self, device_sn: str = None):
        if device_sn:
            self.driver = UiDriver.connect(device_sn=device_sn)
        else:
            self.driver = UiDriver.connect()
        logger.info(f"设备已连接: {self.driver.device_sn}")

    def close(self):
        self.driver.close()

    # ══════════════════════════════════════════════════
    # 页面状态检测
    # ══════════════════════════════════════════════════

    def is_in_chat_page(self) -> bool:
        """检测当前是否已在某个助手的对话页面内"""
        try:
            if self.driver.find_component(BY.key("id_text_input")):
                return True
            if self.driver.find_component(BY.key("float_bar.keyboard_button.icon24")):
                return True
        except Exception:
            pass
        return False

    def is_in_conversation_list(self) -> bool:
        """检测当前是否在小艺对话列表页"""
        try:
            items = self.driver.find_all_components(BY.type("ListItem"))
            if not items:
                return False
            in_chat = (
                self.driver.find_component(BY.key("id_text_input")) or
                self.driver.find_component(BY.key("float_bar.keyboard_button.icon24"))
            )
            return not in_chat
        except Exception:
            return False

    def is_backend_error(self) -> bool:
        """
        检测当前对话页面是否存在后端异常。
        判定标准：最新的回复卡片中出现"任务执行异常"或"任务处理中断了~"文字。
        """
        try:
            # 检查异常文字
            error_texts = ["任务执行异常，请重试~", "任务处理中断了~"]
            for text in error_texts:
                comp = self.driver.find_component(BY.text(text))
                if comp:
                    logger.warning(f"检测到后端异常: '{text}'")
                    return True
        except Exception as e:
            logger.debug(f"异常检测出错: {e}")
        return False

    # ══════════════════════════════════════════════════
    # App 导航
    # ══════════════════════════════════════════════════

    def launch_and_enter(self, agent: str = "xiaoyi"):
        """杀进程后重新启动小艺，进入指定智能体对话页面"""
        logger.info(f"启动小艺，进入: {agent}")
        self.driver.stop_app("com.huawei.hmos.vassistant")
        time.sleep(2)
        Launcher.start_app(self.driver, "小艺")
        time.sleep(2)
        self._enter_agent(agent)

    def _enter_agent(self, agent: str):
        """在对话列表中找到目标智能体并点击进入"""
        target = AGENT_TEXT.get(agent, "小艺")

        # 第一步：BY.text 全局精确匹配
        try:
            comp = self.driver.find_component(BY.text(target))
            if comp:
                logger.info(f"BY.text 精确匹配成功: '{target}'")
                comp.click()
                time.sleep(1)
                self._ensure_text_input_mode()
                return
        except Exception as e:
            logger.debug(f"BY.text 匹配异常: {e}")

        # 第二步：遍历 ListItem，用 get_component_property 读文字
        try:
            items = self.driver.find_all_components(BY.type("ListItem"))
            for item in items:
                try:
                    text = self.driver.get_component_property(item, "text")
                    if text and text.strip() == target:
                        logger.info(f"get_component_property 精确匹配成功: '{target}'")
                        item.click()
                        time.sleep(1)
                        self._ensure_text_input_mode()
                        return
                except Exception:
                    continue
        except Exception as e:
            logger.debug(f"ListItem 遍历异常: {e}")
            items = []

        # 第三步：降级使用硬编码索引
        idx = AGENT_INDEX_FALLBACK.get(agent, 2)
        logger.warning(f"未找到精确匹配 '{target}'，降级使用索引 {idx}")
        try:
            items[idx].click()
        except Exception:
            fallback_items = self.driver.find_all_components(BY.type("ListItem"))
            fallback_items[idx].click()
        time.sleep(1)
        self._ensure_text_input_mode()

    def _ensure_text_input_mode(self):
        """如果当前是语音模式，切换到文字输入模式"""
        if not self.driver.find_component(BY.key("id_text_input")):
            logger.info("语音模式，切换到文字...")
            self.driver.touch(BY.key("float_bar.keyboard_button.icon24"))
            time.sleep(0.5)

    def return_to_conversation(self, agent: str = "xiaoyi"):
        """从其他 App 切回小艺对话页面"""
        logger.info("返回小艺对话页面...")
        Launcher.start_app(self.driver, "小艺")
        time.sleep(2)
        self._enter_agent(agent)

    # ══════════════════════════════════════════════════
    # 菜单内部工具
    # ══════════════════════════════════════════════════

    def _open_agent_menu(self):
        """点击右上角四个点按钮，打开智能体菜单"""
        self.driver.touch(_MENU_BTN)
        time.sleep(1)

    def _scroll_agent_menu(self):
        """向上滑动菜单，露出重置/清除上下文/删除对话记录"""
        self.driver.shell(_MENU_SCROLL)
        time.sleep(0.5)

    # ══════════════════════════════════════════════════
    # 恢复操作
    # ══════════════════════════════════════════════════

    def recover_restart(self) -> bool:
        """
        恢复方式1 - 重启：
        打开菜单 → 点重启 → 确定重启 → 等待180s后端重启
        适用于：任务执行缓慢、无响应等轻度异常
        """
        logger.info("执行恢复: 重启")
        try:
            self._open_agent_menu()
            self.driver.find_component(BY.text("重启")).click()
            time.sleep(1)
            self.driver.find_component(BY.key("advanced_dialog_button_1")).click()
            time.sleep(180)
            logger.info("重启完成")
            return True
        except Exception as e:
            logger.error(f"重启失败: {e}")
            return False

    def recover_upgrade(self) -> bool:
        """
        恢复方式2 - 升级：
        打开菜单 → 点升级 → 立刻升级 → 等待180s
        适用于：版本过旧导致的异常
        """
        logger.info("执行恢复: 升级")
        try:
            self._open_agent_menu()
            self.driver.find_component(BY.text("升级")).click()
            time.sleep(1)
            self.driver.find_component(BY.key("advanced_dialog_button_1")).click()
            time.sleep(180)
            logger.info("升级完成")
            return True
        except Exception as e:
            logger.error(f"升级失败: {e}")
            return False

    def recover_reset(self, persona: str = "办公搭子") -> bool:
        """
        恢复方式3 - 重置：
        打开菜单 → 滚动 → 点重置 → 确定重置 → 选择人格 → 立刻唤醒 → 等待180s
        适用于：后端环境严重损坏，需要彻底重置
        注意：会清除所有数据，谨慎使用

        persona: 重置后选择的人格，默认"办公搭子"
                 可选值："默认人格" | "信息猎手" | "办公搭子" | "创作天才"
        """
        logger.info(f"执行恢复: 重置，人格={persona}")
        try:
            self._open_agent_menu()
            self._scroll_agent_menu()
            self.driver.find_component(BY.text("重置")).click()
            time.sleep(1)
            self.driver.find_component(BY.key("advanced_dialog_button_1")).click()
            time.sleep(2)
            self.driver.find_component(BY.text(persona)).click()
            time.sleep(0.5)
            self.driver.find_component(BY.text("立刻唤醒")).click()
            time.sleep(180)
            logger.info(f"重置完成，人格: {persona}")
            return True
        except Exception as e:
            logger.error(f"重置失败: {e}")
            return False

    def recover_clear_context(self) -> bool:
        """
        恢复方式4 - 清除上下文：
        打开菜单 → 滚动 → 点清除上下文 → 等待5s生效
        适用于：上下文过长或污染导致的异常，不丢失对话记录
        """
        logger.info("执行恢复: 清除上下文")
        try:
            self._open_agent_menu()
            self._scroll_agent_menu()
            self.driver.find_component(BY.text("清除上下文")).click()
            time.sleep(5)
            logger.info("清除上下文完成")
            return True
        except Exception as e:
            logger.error(f"清除上下文失败: {e}")
            return False

    def recover_delete_history(self) -> bool:
        """
        恢复方式5 - 删除对话记录：
        打开菜单 → 滚动 → 点删除对话记录 → 等待5s生效
        适用于：对话记录异常或需要彻底清空历史
        """
        logger.info("执行恢复: 删除对话记录")
        try:
            self._open_agent_menu()
            self._scroll_agent_menu()
            self.driver.find_component(BY.text("删除对话记录")).click()
            time.sleep(5)
            logger.info("删除对话记录完成")
            return True
        except Exception as e:
            logger.error(f"删除对话记录失败: {e}")
            return False

    def recover_agent(self, level: int = 1, agent: str = "xiaoyi") -> bool:
        """
        分级恢复入口。检测到后端异常后，按级别执行对应恢复策略。

        level 1 - 清除上下文（最轻，5s，保留数据）
        level 2 - 重启（中度，180s，不丢数据）
        level 3 - 删除对话记录（180s，丢对话历史）
        level 4 - 升级（180s）
        level 5 - 重置（最重，180s，清除所有数据）

        典型用法：
            if device.is_backend_error():
                device.recover_agent(level=1)
        """
        logger.info(f"开始分级恢复，level={level}")

        if level == 1:
            ok = self.recover_clear_context()
        elif level == 2:
            ok = self.recover_restart()
        elif level == 3:
            ok = self.recover_delete_history()
        elif level == 4:
            ok = self.recover_upgrade()
        elif level == 5:
            ok = self.recover_reset()
        else:
            logger.error(f"无效的恢复级别: {level}")
            return False

        if not ok:
            logger.error(f"level {level} 恢复操作失败")
            return False

        # 恢复后重新导航回对话页
        logger.info("恢复后重新进入对话页...")
        self.launch_and_enter(agent)
        return self.is_in_chat_page()

    # ══════════════════════════════════════════════════
    # L1 基础恢复（兜底）
    # ══════════════════════════════════════════════════

    def basic_recover(self, agent: str = "xiaoyi") -> bool:
        """
        最基础的恢复：直接重启 App，重新导航到对话页面。
        用于 App 闪退、输入框消失等 UI 层面的问题（非后端异常）。
        """
        logger.warning("基础恢复：重启 App...")
        try:
            self.launch_and_enter(agent)
            if self.driver.find_component(BY.key("id_text_input")):
                logger.info("基础恢复成功")
                return True
            logger.error("基础恢复失败：输入框不可用")
            return False
        except Exception as e:
            logger.error(f"基础恢复异常: {e}")
            return False

    # ══════════════════════════════════════════════════
    # 屏幕状态查询
    # ══════════════════════════════════════════════════

    def get_all_screen_text(self) -> list[str]:
        """获取屏幕所有 Text 组件的文字内容"""
        texts = []
        try:
            for comp in self.driver.find_all_components(BY.type("Text")):
                t = comp.getText()
                if t and t.strip():
                    texts.append(t.strip())
        except Exception as e:
            logger.warning(f"获取屏幕文字失败: {e}")
        return texts

    def get_all_screen_components(self) -> list[dict]:
        """获取屏幕所有可交互组件的信息，供上层判断页面状态"""
        result = []
        try:
            for comp_type in ["Button", "Text", "TextInput", "Image", "ListItem"]:
                for comp in self.driver.find_all_components(BY.type(comp_type)):
                    info = {"type": comp_type, "key": "", "text": ""}
                    try:
                        info["key"] = comp.getKey() or ""
                    except Exception:
                        pass
                    try:
                        info["text"] = comp.getText() or ""
                    except Exception:
                        pass
                    if info["key"] or info["text"]:
                        result.append(info)
        except Exception as e:
            logger.warning(f"获取组件信息失败: {e}")
        return result

    # ══════════════════════════════════════════════════
    # 发送消息
    # ══════════════════════════════════════════════════

    def send_message(self, text: str) -> bool:
        """向输入框输入文字并按回车发送"""
        logger.info(f"发送: {text[:80]}")
        try:
            self._ensure_text_input_mode()

            arrow = self.driver.find_component(BY.key("click_to_bottom.button"))
            if arrow:
                arrow.click()
                time.sleep(0.3)

            input_box = self.driver.find_component(BY.key("id_text_input"))
            if not input_box:
                logger.error("发送失败：未找到输入框")
                return False

            input_box.click()
            time.sleep(0.1)
            self.driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.A)
            time.sleep(0.05)
            self.driver.shell("uitest uiInput keyEvent 2055")
            time.sleep(0.1)

            self.driver.input_text(BY.key("id_text_input"), text)
            time.sleep(0.2)

            current_text = (self.driver.find_component(BY.key("id_text_input")).getText() or "").strip()
            if current_text != text.strip():
                logger.warning(
                    "输入框校验不一致，期望=%r 实际=%r",
                    text[:80],
                    current_text[:80],
                )

            self.driver.shell("uitest uiInput keyEvent 2054")
            time.sleep(0.6)
            return True
        except Exception as e:
            logger.error(f"发送消息失败: {e}", exc_info=True)
            return False

    # ══════════════════════════════════════════════════
    # 等待回复
    # ══════════════════════════════════════════════════

    def wait_for_reply(self, timeout: float = 300.0, warn_on_timeout: bool = True) -> bool:
        """
        轮询等待回复完成。
        判定标准：复制按钮出现，或检测到后端异常文字（提前终止）。
        """
        logger.info("等待回复完成...")
        start = time.time()

        while time.time() - start < timeout:
            try:
                if self.driver.find_component(
                    BY.key("streamTextCard.build.square.button")
                ):
                    logger.info("回复完成")
                    return True

                # 提前检测异常，避免无效等待
                if self.is_backend_error():
                    logger.warning("等待过程中检测到后端异常，提前终止")
                    return False

                arrow = self.driver.find_component(BY.key("click_to_bottom.button"))
                if arrow:
                    arrow.click()
                    time.sleep(0.2)
            except Exception:
                pass

            time.sleep(0.5)

        if warn_on_timeout:
            logger.warning(f"等待回复超时（{timeout}s）")
        else:
            logger.info(f"等待回复分片超时（{timeout}s），继续轮询")
        return False

    # ══════════════════════════════════════════════════
    # 读取回复
    # ══════════════════════════════════════════════════

    def get_reply(self, mode: str = "input_box") -> str:
        """
        读取 AI 回复内容。

        mode:
          "input_box" — 复制→粘贴到输入框→getText()，快速，上限约2000字
          "notepad"   — 复制→粘贴到备忘录→getText()，慢，无字数限制
        """
        if mode == "notepad":
            return self._get_reply_via_notepad()
        return self._get_reply_via_input_box()

    def _get_reply_via_input_box(self) -> str:
        """方式1：复制→粘贴到输入框读取"""
        self.driver.touch(BY.key("streamTextCard.build.square.button"))
        time.sleep(0.2)

        self.driver.touch(BY.key("id_text_input"))
        time.sleep(0.15)
        self.driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
        time.sleep(0.2)

        comp = self.driver.find_component(BY.key("id_text_input"))
        text = comp.getText() or ""
        logger.info(f"读取回复(输入框): {len(text)} 字")

        # 清空输入框：全选+删除
        self.driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.A)
        time.sleep(0.05)
        self.driver.shell("uitest uiInput keyEvent 2055")
        time.sleep(0.1)

        return text

    def _get_reply_via_notepad(self) -> str:
        """方式2：复制→粘贴到备忘录读取，无字数限制"""
        self.driver.touch(BY.key("streamTextCard.build.square.button"))
        time.sleep(0.5)

        self.driver.start_app("com.huawei.hmos.notepad")
        time.sleep(2)
        self.driver.touch(BY.key("createNote"))
        time.sleep(1)

        self.driver.touch(BY.key("content_area_NoteEditorManager"))
        time.sleep(0.3)
        self.driver.press_combination_key(KeyCode.CTRL_LEFT, KeyCode.V)
        time.sleep(0.5)

        comp = self.driver.find_component(BY.key("content_area_NoteEditorManager"))
        text = comp.getText() or ""
        logger.info(f"读取回复(备忘录): {len(text)} 字")

        self.driver.touch(BY.key("quitEditor"))
        time.sleep(0.5)
        try:
            self.driver.touch(BY.text("不保存"))
            time.sleep(0.3)
        except Exception:
            pass

        return text
