#!/usr/bin/env python3
# coding: UTF-8
"""
recover.py — 小艺Claw 后端异常恢复工具

检测到"任务执行异常"后，执行对应恢复操作。
独立运行，不依赖 device.py。
"""

import logging
from xdevice import platform_logger

platform_logger("DeviceTest").platform_log.setLevel(logging.WARNING)
platform_logger("Hdc").platform_log.setLevel(logging.WARNING)
platform_logger("Device").platform_log.setLevel(logging.WARNING)
platform_logger("DeviceUIProxy").platform_log.setLevel(logging.WARNING)
platform_logger("EnvPool").platform_log.setLevel(logging.WARNING)

from hypium import UiDriver, BY
import time

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

_MENU_BTN = (1134, 215)
_MENU_SCROLL = "uitest uiInput swipe 628 2500 628 800 500"


# ══════════════════════════════════════════════════
# 异常检测
# ══════════════════════════════════════════════════

def is_backend_error(driver: UiDriver) -> bool:
    """检测当前页面是否存在后端异常"""
    error_texts = ["任务执行异常，请重试~", "任务处理中断了~"]
    for text in error_texts:
        try:
            if driver.find_component(BY.text(text)):
                logger.warning(f"检测到后端异常: '{text}'")
                return True
        except Exception:
            pass
    return False


# ══════════════════════════════════════════════════
# 菜单工具
# ══════════════════════════════════════════════════

def _open_menu(driver: UiDriver):
    driver.touch(_MENU_BTN)
    time.sleep(1)

def _scroll_menu(driver: UiDriver):
    driver.shell(_MENU_SCROLL)
    time.sleep(0.5)


# ══════════════════════════════════════════════════
# 恢复操作
# ══════════════════════════════════════════════════

def recover_clear_context(driver: UiDriver) -> bool:
    """清除上下文（最轻，5s，保留数据）"""
    logger.info("执行: 清除上下文")
    try:
        _open_menu(driver)
        _scroll_menu(driver)
        driver.find_component(BY.text("清除上下文")).click()
        time.sleep(5)
        logger.info("清除上下文完成")
        return True
    except Exception as e:
        logger.error(f"清除上下文失败: {e}")
        return False


def recover_restart(driver: UiDriver) -> bool:
    """重启（180s，不丢数据）"""
    logger.info("执行: 重启")
    try:
        _open_menu(driver)
        driver.find_component(BY.text("重启")).click()
        time.sleep(1)
        driver.find_component(BY.key("advanced_dialog_button_1")).click()
        time.sleep(180)
        logger.info("重启完成")
        return True
    except Exception as e:
        logger.error(f"重启失败: {e}")
        return False


def recover_delete_history(driver: UiDriver) -> bool:
    """删除对话记录（5s）"""
    logger.info("执行: 删除对话记录")
    try:
        _open_menu(driver)
        _scroll_menu(driver)
        driver.find_component(BY.text("删除对话记录")).click()
        time.sleep(5)
        logger.info("删除对话记录完成")
        return True
    except Exception as e:
        logger.error(f"删除对话记录失败: {e}")
        return False


def recover_upgrade(driver: UiDriver) -> bool:
    """升级（180s）"""
    logger.info("执行: 升级")
    try:
        _open_menu(driver)
        driver.find_component(BY.text("升级")).click()
        time.sleep(1)
        driver.find_component(BY.key("advanced_dialog_button_1")).click()
        time.sleep(180)
        logger.info("升级完成")
        return True
    except Exception as e:
        logger.error(f"升级失败: {e}")
        return False


def recover_reset(driver: UiDriver, persona: str = "办公搭子") -> bool:
    """重置（最重，180s，清除所有数据）"""
    logger.info(f"执行: 重置，人格={persona}")
    try:
        _open_menu(driver)
        _scroll_menu(driver)
        driver.find_component(BY.text("重置")).click()
        time.sleep(1)
        driver.find_component(BY.key("advanced_dialog_button_1")).click()
        time.sleep(2)
        driver.find_component(BY.text(persona)).click()
        time.sleep(0.5)
        driver.find_component(BY.text("立刻唤醒")).click()
        time.sleep(180)
        logger.info(f"重置完成，人格: {persona}")
        return True
    except Exception as e:
        logger.error(f"重置失败: {e}")
        return False


# ══════════════════════════════════════════════════
# 分级恢复入口
# ══════════════════════════════════════════════════

def recover_agent(driver: UiDriver, level: int = 1) -> bool:
    """
    分级恢复入口。

    level 1 — 清除上下文（最轻，5s）
    level 2 — 重启（180s）
    level 3 — 删除对话记录（5s）
    level 4 — 升级（180s）
    level 5 — 重置（最重，180s）
    """
    funcs = {
        1: recover_clear_context,
        2: recover_restart,
        3: recover_delete_history,
        4: recover_upgrade,
        5: recover_reset,
    }
    func = funcs.get(level)
    if not func:
        logger.error(f"无效的恢复级别: {level}")
        return False
    return func(driver)


# ══════════════════════════════════════════════════
# 交互式入口
# ══════════════════════════════════════════════════

if __name__ == "__main__":
    menu = {
        "1": "清除上下文",
        "2": "重启",
        "3": "删除对话记录",
        "4": "升级",
        "5": "重置",
        "0": "仅检测异常（不恢复）",
    }

    print("\n可用操作：")
    for k, v in menu.items():
        print(f"  {k}. {v}")

    choice = input("\n选择操作编号: ").strip()
    if choice not in menu:
        print("无效输入")
        exit(1)

    driver = UiDriver.connect(log_level="warn")
    try:
        if choice == "0":
            result = is_backend_error(driver)
            print(f"后端异常: {'是' if result else '否'}")
        else:
            level = int(choice)
            # 先检测异常
            if not is_backend_error(driver):
                confirm = input("当前未检测到异常，仍要继续？(y/n): ").strip()
                if confirm.lower() != "y":
                    print("已取消")
                    exit(0)
            result = recover_agent(driver, level)
            print(f"{'成功' if result else '失败'}: {menu[choice]}")
    finally:
        driver.close()