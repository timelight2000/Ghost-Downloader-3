from __future__ import annotations

from typing import TYPE_CHECKING

from app.config.cfg import BoolValidator, ConfigItem
from app.models.pack import PackConfig

if TYPE_CHECKING:
    from PySide6.QtWidgets import QWidget
    from app.view.components.setting_card_group import CollapsibleSettingCardGroup


class YifileConfig(PackConfig):
    isEnabled = ConfigItem("Yifile", "Enabled", True, BoolValidator())
    cookie = ConfigItem("Yifile", "Cookie", "")

    def settingGroups(self, parent: QWidget) -> list[CollapsibleSettingCardGroup]:
        from qfluentwidgets import FluentIcon, SwitchSettingCard
        from app.view.components.setting_card_group import CollapsibleSettingCardGroup
        from app.view.components.setting_cards import LineEditSettingCard

        group = CollapsibleSettingCardGroup(self.tr("YiFile 下载"), "yifile", parent)
        group.addSettingCards([
            SwitchSettingCard(
                FluentIcon.LINK, self.tr("解析 YiFile 分享链接"),
                self.tr("粘贴 yifile.com/f/… 分享链接自动提取直链、下载并解密，解密后删除临时加密文件"),
                self.isEnabled, group,
            ),
            LineEditSettingCard(
                FluentIcon.CERTIFICATE, self.tr("YiFile Cookie"),
                self.tr("浏览器登录 yifile.com 后打开分享页，从请求头复制完整 Cookie 粘贴到这里；免登录分享可留空"),
                self.cookie, group,
                placeholder="yifile_session=…; …",
            ),
        ])
        return [group]


yifileConfig = YifileConfig()
