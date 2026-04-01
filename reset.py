import logging
import time
from hypium import UiDriver, BY

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

MENU_BUTTON_COORD = (1134, 215)

def _open_menu(driver):
    driver.touch(MENU_BUTTON_COORD)
    time.sleep(1)

def _scroll_menu_down(driver):
    driver.shell("uitest uiInput swipe 628 2500 628 800 500")
    time.sleep(0.5)

def reset_agent(driver):
    try:
        _open_menu(driver)
        _scroll_menu_down(driver)
        driver.find_component(BY.text("重置")).click()
        time.sleep(1)
        driver.find_component(BY.key("advanced_dialog_button_1")).click()
        time.sleep(2)
        driver.find_component(BY.text("默认人格")).click()
        time.sleep(0.5)
        driver.find_component(BY.text("立刻唤醒")).click()
        time.sleep(5)
        logger.info("重置完成，人格：办公搭子")
        return True
    except Exception as e:
        logger.error(f"重置失败: {e}")
        return False

driver = UiDriver.connect()
try:
    reset_agent(driver)
finally:
    driver.close()