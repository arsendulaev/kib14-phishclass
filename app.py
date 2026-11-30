import os

import streamlit as st

from classifier import analyze_message
from triage import ENTERED, STAGES, response_steps


st.set_page_config(page_title="PhishClass", page_icon="🔎")
st.title("Классификатор фишинга")
st.write("Вставьте текст сообщения или URL и укажите, что успел сделать получатель.")

api_key = os.getenv("OPENAI_API_KEY", "").strip()
with st.form("analysis"):
    email = st.text_area("Текст письма", height=150, max_chars=12_000)
    url = st.text_input("URL", max_chars=2_048)
    stage = st.radio("Что уже произошло?", STAGES, index=None)
    external = False
    if api_key:
        external = st.checkbox("Отправить текст и URL во внешний сервис OpenAI для анализа")
    submitted = st.form_submit_button("Проанализировать", type="primary")

if submitted:
    st.session_state.pop("assessment", None)
    email, url = email.strip(), url.strip()
    if email or url:
        with st.spinner("Анализируем признаки фишинга…"):
            result = analyze_message(email, url, api_key if external else "")
            reported_stage = stage or (ENTERED if result.disclosed else None)
            st.session_state.assessment = result, reported_stage
            st.session_state.revision = st.session_state.get("revision", 0) + 1
    else:
        st.warning("Введите текст письма или URL.")

if "assessment" in st.session_state:
    result, reported_stage = st.session_state.assessment
    st.subheader("Предполагаемый вектор доставки")
    st.write(", ".join(result.vectors) if result.vectors else "По этим данным определить нельзя.")
    if result.evidence:
        st.caption("Признаки в сообщении")
        for observation in result.evidence:
            st.write("• " + observation)

    st.subheader("Возможные техники")
    if result.techniques:
        for technique in result.techniques:
            st.markdown(f"**{technique.name}**")
            st.write(technique.risk)
    else:
        st.info("По введённым данным мало признаков для определения техники.")
    st.caption(result.source)

    st.subheader("Чеклист реагирования")
    if reported_stage:
        st.caption("Ситуация при анализе — " + reported_stage.lower() + ". Выполняйте шаги сверху вниз.")
    for index, step in enumerate(response_steps(result.techniques, reported_stage), start=1):
        st.checkbox(f"{index}. {step}", key=f"step_{st.session_state.revision}_{index}")
