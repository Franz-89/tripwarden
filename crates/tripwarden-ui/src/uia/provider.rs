// Adapted from RustTaskManager, by the same author and under the same licence.
//! The elements as Windows wants them. They hold no facts: each question is answered from the
//! tree as it is then, on whatever thread it comes.
use super::{
    Act, Bridge,
    tree::{Id, Kind, Node, Role, Tree, Way},
    variant::{
        make_i32_safearray, make_unknown_safearray, variant_bool, variant_bstr, variant_empty,
        variant_i32,
    },
};
use crate::screen::Target;
use std::{ptr::null_mut, sync::Arc};
use windows::Win32::{
    Foundation::{E_INVALIDARG, HWND},
    System::{Com::SAFEARRAY, Variant::VARIANT},
    UI::Accessibility::{self as uia, *},
};
use windows_core::{BOOL, ComObjectInterface, Error, HRESULT, IUnknown, Result, implement};

/// One press of an arrow of a scrollbar.
const STEP: f32 = 40.0;

fn error(code: u32) -> Error {
    Error::from_hresult(HRESULT(code.cast_signed()))
}

fn gone() -> Error {
    error(UIA_E_ELEMENTNOTAVAILABLE)
}

fn impossible() -> Error {
    error(UIA_E_INVALIDOPERATION)
}

/// Success, and a null pointer: there is none.
fn nothing<T>() -> Result<T> {
    Err(Error::empty())
}

/// The window itself.
pub(super) fn root(bridge: Arc<Bridge>) -> IRawElementProviderSimple {
    Root { bridge }.into()
}

pub(super) fn node(bridge: Arc<Bridge>, id: Id) -> IRawElementProviderSimple {
    Element { bridge, id }.into()
}

fn fragment(bridge: &Arc<Bridge>, id: Option<Id>) -> IRawElementProviderFragment {
    let bridge = Arc::clone(bridge);
    match id {
        Some(id) => Element { bridge, id }.into(),
        None => Root { bridge }.into(),
    }
}

fn way(direction: NavigateDirection) -> Option<Way> {
    match direction {
        uia::NavigateDirection_Parent => Some(Way::Parent),
        uia::NavigateDirection_NextSibling => Some(Way::Next),
        uia::NavigateDirection_PreviousSibling => Some(Way::Previous),
        uia::NavigateDirection_FirstChild => Some(Way::First),
        uia::NavigateDirection_LastChild => Some(Way::Last),
        _ => None,
    }
}

#[implement(
    IRawElementProviderSimple,
    IRawElementProviderFragment,
    IRawElementProviderFragmentRoot
)]
struct Root {
    bridge: Arc<Bridge>,
}

impl Root {
    fn there(&self) -> Result<()> {
        self.bridge.is_alive().then_some(()).ok_or_else(gone)
    }
}

impl IRawElementProviderSimple_Impl for Root_Impl {
    fn ProviderOptions(&self) -> Result<ProviderOptions> {
        Ok(ProviderOptions_ServerSideProvider)
    }

    fn GetPatternProvider(&self, _pattern: UIA_PATTERN_ID) -> Result<IUnknown> {
        nothing()
    }

    fn GetPropertyValue(&self, _property: UIA_PROPERTY_ID) -> Result<VARIANT> {
        self.there()?;
        // Windows knows the title and the rest.
        Ok(variant_empty())
    }

    fn HostRawElementProvider(&self) -> Result<IRawElementProviderSimple> {
        self.there()?;
        // SAFETY: The window is there until the bridge says that it is not.
        unsafe { UiaHostProviderFromHwnd(HWND(self.bridge.window())) }
    }
}

impl IRawElementProviderFragment_Impl for Root_Impl {
    fn Navigate(&self, direction: NavigateDirection) -> Result<IRawElementProviderFragment> {
        self.there()?;
        let inside = match way(direction) {
            Some(way @ (Way::First | Way::Last)) => self.bridge.tree().go(None, way),
            _ => None,
        };
        match inside {
            Some(id) => Ok(fragment(&self.bridge, Some(id))),
            None => nothing(),
        }
    }

    fn GetRuntimeId(&self) -> Result<*mut SAFEARRAY> {
        // It has the one of the window.
        Ok(null_mut())
    }

    fn BoundingRectangle(&self) -> Result<UiaRect> {
        self.there()?;
        Ok(self.bridge.around())
    }

    fn GetEmbeddedFragmentRoots(&self) -> Result<*mut SAFEARRAY> {
        Ok(null_mut())
    }

    fn SetFocus(&self) -> Result<()> {
        // Windows gives the keyboard to the window before it asks for this.
        self.there()
    }

    fn FragmentRoot(&self) -> Result<IRawElementProviderFragmentRoot> {
        let bridge = Arc::clone(&self.bridge);
        Ok(Root { bridge }.into())
    }
}

impl IRawElementProviderFragmentRoot_Impl for Root_Impl {
    fn ElementProviderFromPoint(&self, x: f64, y: f64) -> Result<IRawElementProviderFragment> {
        self.there()?;
        let point = self.bridge.point(x, y);
        let id = self.bridge.tree().hit(point);
        Ok(fragment(&self.bridge, id))
    }

    fn GetFocus(&self) -> Result<IRawElementProviderFragment> {
        self.there()?;
        if !self.bridge.has_keyboard() {
            return nothing();
        }
        let id = self.bridge.tree().focus();
        Ok(fragment(&self.bridge, id))
    }
}

#[implement(
    IRawElementProviderSimple,
    IRawElementProviderFragment,
    IInvokeProvider,
    IToggleProvider,
    IExpandCollapseProvider,
    ISelectionProvider,
    ISelectionItemProvider,
    IScrollProvider,
    IScrollItemProvider
)]
struct Element {
    bridge: Arc<Bridge>,
    id: Id,
}

impl Element {
    /// What the tree says of this element now.
    fn read<T>(&self, read: impl FnOnce(&Tree, &Node) -> T) -> Result<T> {
        if !self.bridge.is_alive() {
            return Err(gone());
        }
        let tree = self.bridge.tree();
        let node = tree.get(self.id).ok_or_else(gone)?;
        Ok(read(&tree, node))
    }

    /// What pressing it presses. The window looks again whether it can be pressed.
    fn pressable(&self) -> Result<Target> {
        let (target, enabled) = self.read(|_, node| (node.target, node.enabled))?;
        let target = target.ok_or_else(impossible)?;
        enabled
            .then_some(target)
            .ok_or_else(|| error(UIA_E_ELEMENTNOTENABLED))
    }

    fn open(&self, open: bool) -> Result<()> {
        let (opens, enabled) = self.read(|_, node| (node.opens, node.enabled))?;
        let (target, _) = opens.ok_or_else(impossible)?;
        if !enabled {
            return Err(error(UIA_E_ELEMENTNOTENABLED));
        }
        self.bridge.ask(Act::Open(target, open), true);
        Ok(())
    }

    fn scroll(&self, to: impl FnOnce(&Tree) -> Option<f32>) -> Result<()> {
        let to = self.read(|tree, _| to(tree))?.ok_or_else(impossible)?;
        self.bridge.ask(Act::Scroll(to), true);
        Ok(())
    }
}

fn control_type(role: Role) -> UIA_CONTROLTYPE_ID {
    match role {
        Role::Tabs => UIA_TabControlTypeId,
        Role::Tab => UIA_TabItemControlTypeId,
        Role::Button => UIA_ButtonControlTypeId,
        Role::Switch => UIA_CheckBoxControlTypeId,
        Role::Option => UIA_RadioButtonControlTypeId,
        Role::Group => UIA_GroupControlTypeId,
        Role::Text => UIA_TextControlTypeId,
        Role::Content => UIA_PaneControlTypeId,
        Role::Status => UIA_StatusBarControlTypeId,
    }
}

fn has(tree: &Tree, node: &Node, pattern: UIA_PATTERN_ID) -> bool {
    match pattern {
        uia::UIA_InvokePatternId => node.role == Role::Button,
        uia::UIA_TogglePatternId => node.on.is_some(),
        uia::UIA_ExpandCollapsePatternId => node.opens.is_some(),
        uia::UIA_SelectionPatternId => node.role == Role::Tabs || node.id.kind == Kind::Choice,
        uia::UIA_SelectionItemPatternId => node.selected.is_some(),
        uia::UIA_ScrollPatternId => node.role == Role::Content,
        uia::UIA_ScrollItemPatternId => tree.scrolls(node.id),
        _ => false,
    }
}

impl IRawElementProviderSimple_Impl for Element_Impl {
    fn ProviderOptions(&self) -> Result<ProviderOptions> {
        Ok(ProviderOptions_ServerSideProvider)
    }

    fn GetPatternProvider(&self, pattern: UIA_PATTERN_ID) -> Result<IUnknown> {
        if self.read(|tree, node| has(tree, node, pattern))? {
            Ok(<Self as ComObjectInterface<IUnknown>>::as_interface_ref(self).to_owned())
        } else {
            nothing()
        }
    }

    fn GetPropertyValue(&self, property: UIA_PROPERTY_ID) -> Result<VARIANT> {
        self.read(|tree, node| match property {
            uia::UIA_ControlTypePropertyId => variant_i32(control_type(node.role).0),
            uia::UIA_NamePropertyId => variant_bstr(&node.name),
            uia::UIA_HelpTextPropertyId if !node.help.is_empty() => variant_bstr(&node.help),
            uia::UIA_AutomationIdPropertyId => {
                let Id {
                    kind, card, index, ..
                } = node.id;
                variant_bstr(&format!("{kind:?}.{card}.{index}"))
            }
            uia::UIA_FrameworkIdPropertyId => variant_bstr("Win32"),
            uia::UIA_IsControlElementPropertyId | uia::UIA_IsContentElementPropertyId => {
                variant_bool(true)
            }
            uia::UIA_IsEnabledPropertyId => variant_bool(node.enabled),
            uia::UIA_IsOffscreenPropertyId => variant_bool(tree.seen(node.id).is_none()),
            uia::UIA_IsKeyboardFocusablePropertyId => variant_bool(node.focusable()),
            uia::UIA_HasKeyboardFocusPropertyId => {
                variant_bool(tree.focus() == Some(node.id) && self.bridge.has_keyboard())
            }
            _ => variant_empty(),
        })
    }

    fn HostRawElementProvider(&self) -> Result<IRawElementProviderSimple> {
        nothing()
    }
}

impl IRawElementProviderFragment_Impl for Element_Impl {
    fn Navigate(&self, direction: NavigateDirection) -> Result<IRawElementProviderFragment> {
        let Some(way) = way(direction) else {
            return nothing();
        };
        match self.read(|tree, _| tree.go(Some(self.id), way))? {
            Some(id) => Ok(fragment(&self.bridge, Some(id))),
            None if way == Way::Parent => Ok(fragment(&self.bridge, None)),
            None => nothing(),
        }
    }

    fn GetRuntimeId(&self) -> Result<*mut SAFEARRAY> {
        make_i32_safearray(&self.id.runtime())
    }

    fn BoundingRectangle(&self) -> Result<UiaRect> {
        let seen = self.read(|tree, _| tree.seen(self.id))?;
        Ok(seen.map_or_else(UiaRect::default, |rect| self.bridge.place(rect)))
    }

    fn GetEmbeddedFragmentRoots(&self) -> Result<*mut SAFEARRAY> {
        Ok(null_mut())
    }

    fn SetFocus(&self) -> Result<()> {
        let target = self.pressable()?;
        self.bridge.ask(Act::Focus(target), true);
        Ok(())
    }

    fn FragmentRoot(&self) -> Result<IRawElementProviderFragmentRoot> {
        let bridge = Arc::clone(&self.bridge);
        Ok(Root { bridge }.into())
    }
}

impl IInvokeProvider_Impl for Element_Impl {
    fn Invoke(&self) -> Result<()> {
        let target = self.pressable()?;
        // It may close the window, for which nobody must be waiting.
        self.bridge.ask(Act::Press(target), false);
        Ok(())
    }
}

impl IToggleProvider_Impl for Element_Impl {
    fn Toggle(&self) -> Result<()> {
        let target = self.pressable()?;
        self.bridge.ask(Act::Press(target), true);
        Ok(())
    }

    fn ToggleState(&self) -> Result<ToggleState> {
        match self.read(|_, node| node.on)? {
            Some(true) => Ok(ToggleState_On),
            Some(false) => Ok(ToggleState_Off),
            None => Err(impossible()),
        }
    }
}

impl IExpandCollapseProvider_Impl for Element_Impl {
    fn Expand(&self) -> Result<()> {
        self.open(true)
    }

    fn Collapse(&self) -> Result<()> {
        self.open(false)
    }

    fn ExpandCollapseState(&self) -> Result<ExpandCollapseState> {
        match self.read(|_, node| node.opens)? {
            Some((_, true)) => Ok(ExpandCollapseState_Expanded),
            Some((_, false)) => Ok(ExpandCollapseState_Collapsed),
            None => Err(impossible()),
        }
    }
}

impl ISelectionProvider_Impl for Element_Impl {
    fn GetSelection(&self) -> Result<*mut SAFEARRAY> {
        let chosen = self.read(|tree, _| tree.chosen(self.id))?;
        let chosen: Vec<IUnknown> = chosen
            .into_iter()
            .map(|id| node(Arc::clone(&self.bridge), id).into())
            .collect();
        make_unknown_safearray(&chosen)
    }

    fn CanSelectMultiple(&self) -> Result<BOOL> {
        Ok(false.into())
    }

    fn IsSelectionRequired(&self) -> Result<BOOL> {
        // The settings have a page of their own, and then no tab is chosen.
        self.read(|_, node| (node.role != Role::Tabs).into())
    }
}

impl ISelectionItemProvider_Impl for Element_Impl {
    fn Select(&self) -> Result<()> {
        let target = self.pressable()?;
        if self.read(|_, node| node.selected)? != Some(true) {
            self.bridge.ask(Act::Press(target), true);
        }
        Ok(())
    }

    fn AddToSelection(&self) -> Result<()> {
        self.Select()
    }

    fn RemoveFromSelection(&self) -> Result<()> {
        Err(impossible())
    }

    fn IsSelected(&self) -> Result<BOOL> {
        self.read(|_, node| (node.selected == Some(true)).into())
    }

    fn SelectionContainer(&self) -> Result<IRawElementProviderSimple> {
        match self.read(|tree, _| tree.parent(self.id))? {
            Some(id) => Ok(node(Arc::clone(&self.bridge), id)),
            None => nothing(),
        }
    }
}

impl IScrollItemProvider_Impl for Element_Impl {
    fn ScrollIntoView(&self) -> Result<()> {
        self.scroll(|tree| tree.scroll_to(self.id))
    }
}

impl IScrollProvider_Impl for Element_Impl {
    fn Scroll(&self, _across: ScrollAmount, down: ScrollAmount) -> Result<()> {
        self.scroll(|tree| {
            let page = (tree.view.viewport.height() - STEP).max(STEP);
            let step = match down {
                uia::ScrollAmount_LargeDecrement => -page,
                uia::ScrollAmount_SmallDecrement => -STEP,
                uia::ScrollAmount_SmallIncrement => STEP,
                uia::ScrollAmount_LargeIncrement => page,
                _ => 0.0,
            };
            Some((tree.view.scroll + step).clamp(0.0, tree.view.max_scroll))
        })
    }

    fn SetScrollPercent(&self, _across: f64, down: f64) -> Result<()> {
        if down == UIA_ScrollPatternNoScroll {
            return Ok(());
        }
        if !(0.0..=100.0).contains(&down) {
            return Err(Error::from_hresult(E_INVALIDARG));
        }
        self.scroll(|tree| Some(tree.view.max_scroll * (down / 100.0) as f32))
    }

    fn HorizontalScrollPercent(&self) -> Result<f64> {
        Ok(UIA_ScrollPatternNoScroll)
    }

    fn VerticalScrollPercent(&self) -> Result<f64> {
        self.read(|tree, _| {
            let view = tree.view;
            if view.max_scroll > 0.0 {
                f64::from((view.scroll / view.max_scroll * 100.0).clamp(0.0, 100.0))
            } else {
                UIA_ScrollPatternNoScroll
            }
        })
    }

    fn HorizontalViewSize(&self) -> Result<f64> {
        Ok(100.0)
    }

    fn VerticalViewSize(&self) -> Result<f64> {
        self.read(|tree, _| {
            let shown = tree.view.viewport.height().max(1.0);
            f64::from(shown / (shown + tree.view.max_scroll) * 100.0)
        })
    }

    fn HorizontallyScrollable(&self) -> Result<BOOL> {
        Ok(false.into())
    }

    fn VerticallyScrollable(&self) -> Result<BOOL> {
        self.read(|tree, _| (tree.view.max_scroll > 0.0).into())
    }
}
